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
const { signGrantStanding, signRegisterPolicyGrant, signRevokePolicyGrant, signAuthorize, signRevokeCapsule, signSetAgentState } = require('./human');

const HUMAN = { kind: 'human', userId: 'user-wael' };
const SEND = { to: 'client@example.com', subject: 'report', body: 'the body' };

// The temp workspace is created and remembered by tests/tmp.js, which removes it on exit.
const tempWorkspace = require('./tmp').tempWorkspace;

// An agent on a real workspace, with a human key enrolled there and a signer that uses it. This is
// the CLI's shape: the agent holds the public key, and signing needs the passphrase.
function agentWithHuman(dir, passphrase) {
  humanKey.enrolHumanKey({ dir: path.join(dir, 'state'), passphrase });
  const signer = async (fields) => {
    const signed = humanKey.signApproval(Object.assign({}, fields, {
      dir: path.join(dir, 'state'), passphrase, userId: 'user-wael'
    }));
    const body = Object.assign({}, signed.statement);
    delete body.signature;
    return { statement: body, signature: signed.signature };
  };
  return createAgent({
authorityFactory: (registry, keys) => require('../src/local-authority').createLocalAuthority({ registry, humanPublicKeyPem: keys.humanPublicKeyPem, humanKeyFingerprint: keys.humanKeyFingerprint }),     userId: 'user-wael', workspace: dir, out: () => {}, env: {}, mode: 'scripted',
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
      a.ok((await h.horus.ledger.list()).some((e) => e.type === 'security.incident' && e.data.incidentType === 'HUMAN_SIGNATURE_REQUIRED'),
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
        params: SEND, policyVersion: agent.horus.authority.policyVersion
      });
      const record = await agent.horus.authority.grantApproval({
        taskId: 'task-1', action: 'email.send', riskLevel: 'R3', params: SEND,
        statement: Object.assign({}, first.statement, { signature: first.signature })
      });
      a.ok(record.id, 'the first use is granted');
      a.ok(fs.existsSync(path.join(dir, 'state', 'nonces.json')), 'the nonce is on disk');

      // A second agent on the same workspace: the state a restarted process would have.
      const reopened = createAgent({
authorityFactory: (registry, keys) => require('../src/local-authority').createLocalAuthority({ registry, humanPublicKeyPem: keys.humanPublicKeyPem, humanKeyFingerprint: keys.humanKeyFingerprint }),         userId: 'user-wael', workspace: dir, out: () => {}, env: {}, mode: 'scripted', approval: { ask: async () => true }
      });
      let refused = null;
      try {
        reopened.horus.kernel.grantApproval({
          taskId: 'task-1', action: 'email.send', riskLevel: 'R3', params: SEND,
          statement: Object.assign({}, first.statement, { signature: first.signature })
        });
      } catch (err) { refused = err; }
      a.ok(refused && /NONCE_REPLAYED/.test(String(refused.message)), 'the replay is refused: ' + String(refused && refused.message));
      const onDisk = JSON.parse(fs.readFileSync(path.join(dir, 'state', 'approvals.json'), 'utf8')).approvals;
      a.equal(onDisk.length, 1, 'still one approval on disk');
      a.equal(onDisk[0].id, record.id, 'and it is the approval the first use created');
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
      const granted = (await agent.horus.ledger.list()).filter((e) => e.type === 'approval.granted');
      a.equal(granted.length, 1, 'one approval');
      const record = (await agent.horus.authority.listApprovals())[0];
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

      // One passphrase for the run, then the answer at the gate: the key is unlocked once and the
      // gate's approval and the capsule that follows both use it.
      const gate = runCli(
        ['search for AI agent governance, write a report and email it to demo@example.com', '--to', 'demo@example.com', '--workspace', dir, '--scripted'],
        'a passphrase\ny\n'
      );
      a.equal(gate.status, 0, 'the run exits 0: ' + (gate.stderr || '').slice(0, 300));
      a.ok(/status: COMPLETED/.test(gate.stdout), 'and completes: ' + gate.stdout.slice(-400));
      a.ok(/approval recorded/.test(gate.stdout), 'with an approval recorded');

      // The same gate with a wrong passphrase signs nothing and runs nothing.
      const wrong = runCli(
        ['search for AI agent governance, write a report and email it to demo@example.com', '--to', 'demo@example.com', '--workspace', dir, '--scripted'],
        'the wrong passphrase\ny\n'
      );
      a.ok(/status: REJECTED/.test(wrong.stdout), 'the run does not complete: ' + wrong.stdout.slice(-300));
      // The reason is in the chain, which is where the truth is; the terminal only says the run was
      // refused.
      const chain = fs.readFileSync(path.join(dir, 'state', 'ledger.jsonl'), 'utf8');
      a.ok(/HUMAN_KEY_WRONG_PASSPHRASE/.test(chain), 'the wrong passphrase is the recorded reason');
    }
  }
,
  {
    // The same forgery, method by method: a hand-built human object is refused everywhere a human
    // decision is recorded, and a signed statement is accepted in its place. Each case names the
    // operation in the statement, so a signature for one cannot be spent on another.
    name: 'HUMAN - every kernel method that records a human decision refuses the object and takes a signature',
    fn: async () => {
      // The shape is right and the signature is not: this is the best a forger can do, and every
      // method has to refuse it. Built from a real statement so the shape is never the reason.
      const corrupted = (statement) => Object.assign({}, statement, { signature: 'ff'.repeat(64) });
      const cases = [
        {
          what: 'grant a standing grant',
          object: (k) => k.grantStandingGrant({ id: 'g1', capability: 'c1', actions: ['web.search'], budget: { maxUses: 1 }, expiresAt: new Date(Date.now() + 3600000).toISOString(), authority: HUMAN }),
          signed: (h, k) => signGrantStanding(k, { id: 'g1', capability: 'c1', actions: ['web.search'], budget: { maxUses: 1 }, expiresAt: new Date(Date.now() + 3600000).toISOString() }, h.human),
          forged: (h, k) => {
            const f = { id: 'g1', capability: 'c1', actions: ['web.search'], budget: { maxUses: 1 }, expiresAt: new Date(Date.now() + 3600000).toISOString() };
            return k.grantStandingGrant(Object.assign({}, f, { statement: corrupted(h.human.statement(Object.assign({ operation: 'grant-standing' }, f))) }));
          }
        },
        {
          what: 'register a policy grant',
          object: (k) => k.registerPolicyGrant({ id: 'pg1', scope: { actions: ['email.send'], params: { 'email.send': { to: { allow: ['a@b.c'] } } } }, authority: HUMAN }),
          signed: (h, k) => signRegisterPolicyGrant(k, { id: 'pg1', scope: { actions: ['email.send'], params: { 'email.send': { to: { allow: ['a@b.c'] } } } } }, h.human),
          forged: (h, k) => {
            const f = { id: 'pg1', scope: { actions: ['email.send'], params: { 'email.send': { to: { allow: ['a@b.c'] } } } } };
            return k.registerPolicyGrant(Object.assign({}, f, { statement: corrupted(h.human.statement(Object.assign({ operation: 'register-policy-grant' }, f))) }));
          }
        },
        {
          what: 'revoke a policy grant',
          object: (k) => k.revokePolicyGrant({ id: 'pg-missing', authority: HUMAN }),
          signed: (h, k) => signRevokePolicyGrant(k, { id: 'pg-missing' }, h.human),
          forged: (h, k) => k.revokePolicyGrant({ id: 'pg-missing', statement: corrupted(h.human.statement({ operation: 'revoke-policy-grant', id: 'pg-missing' })) })
        },
        {
          what: 'issue a capsule',
          object: (k) => k.authorize({ taskId: 't1', agentId: 'agent-1', steps: [{ action: 'web.search', params: { query: 'q' } }], authority: HUMAN, provenance: [{ action: 'web.search', marked: [], taintedDestinations: [] }] }),
          signed: (h, k) => signAuthorize(k, { taskId: 't1', agentId: 'agent-1', steps: [{ action: 'web.search', params: { query: 'q' } }] }, h.human),
          forged: (h, k) => {
            const f = { taskId: 't1', agentId: 'agent-1', steps: [{ action: 'web.search', params: { query: 'q' } }] };
            return k.authorize(Object.assign({}, f, {
              provenance: [{ action: 'web.search', marked: [], taintedDestinations: [] }],
              statement: corrupted(h.human.statement(Object.assign({ operation: 'authorize' }, f)))
            }));
          }
        },
        {
          what: 'revoke a standing grant',
          object: (k) => k.revokeStandingGrant({ id: 'g-missing', authority: HUMAN }),
          signed: (h, k) => signRevokeStanding(k, { id: 'g-missing' }, h.human),
          forged: (h, k) => k.revokeStandingGrant({ id: 'g-missing', statement: corrupted(h.human.statement({ operation: 'revoke-standing', id: 'g-missing' })) })
        },
        {
          what: 'revoke a capsule',
          object: (k) => k.revoke('cap-missing', { authority: HUMAN }),
          signed: (h, k) => signRevokeCapsule(k, 'cap-missing', {}, h.human),
          forged: (h, k) => k.revoke('cap-missing', { statement: corrupted(h.human.statement({ operation: 'revoke-capsule', capsuleId: 'cap-missing' })) })
        },
        {
          what: 'set an agent state (release a quarantine)',
          object: (k) => { k.setAgentState('agent-q', 'QUARANTINED', { by: 'aocs' }); k.setAgentState('agent-q', 'ACTIVE', { authority: HUMAN }); },
          signed: (h, k) => { k.setAgentState('agent-q2', 'QUARANTINED', { by: 'aocs' }); return signSetAgentState(k, 'agent-q2', 'ACTIVE', {}, h.human); },
          forged: (h, k) => {
            k.setAgentState('agent-q3', 'QUARANTINED', { by: 'aocs' });
            return k.setAgentState('agent-q3', 'ACTIVE', { statement: corrupted(h.human.statement({ operation: 'set-agent-state', agentId: 'agent-q3', state: 'ACTIVE' })) });
          }
        }
      ];
      for (const testCase of cases) {
        const h = createHarness();
        let refused = null;
        try { testCase.object(h.horus.kernel); } catch (err) { refused = err; }
        a.ok(refused && /HUMAN_SIGNATURE_REQUIRED/.test(String(refused.message)), testCase.what + ': the object is refused (' + String(refused && refused.message).slice(0, 80) + ')');
        // The signed call may still fail for its own reasons (a missing grant to revoke, an unknown
        // capsule), so what is asserted is that it is no longer a signature refusal.
        let second = null;
        try { testCase.signed(h, h.horus.kernel); } catch (err) { second = err; }
        a.ok(!second || !/HUMAN_SIGNATURE_REQUIRED|STATEMENT_/.test(String(second.message)),
          testCase.what + ': a signed statement gets past the signature check (' + String(second && second.message).slice(0, 90) + ')');

        // The other half of "the object is refused": a statement built by hand is refused too. A
        // forger can copy the whole shape of a statement; what it cannot do is sign it. So the same
        // call with a real signature, its signature bytes replaced, must be refused.
        const h2 = createHarness();
        let forged = null;
        try { testCase.forged(h2, h2.horus.kernel); } catch (err) { forged = err; }
        a.ok(forged && /STATEMENT_BAD_SIGNATURE|HUMAN_SIGNATURE_REQUIRED|STATEMENT_/.test(String(forged.message)),
          testCase.what + ': a hand-built statement is refused (' + String(forged && forged.message).slice(0, 90) + ')');
      }
    }
  },
  {
    // The reproduction the review ran, end to end: two lines of object literal used to buy a standing
    // grant, then a capsule, then a real send. Every step of that is closed, and the same three steps
    // with real signatures still work.
    // The other way in: an unattended run may rest on a standing grant instead of a statement, but
    // only on one the human signed. A grant file that lost its signedBy (written by an older version,
    // or edited) is a grant nobody signed, and it covers nothing.
    name: 'HUMAN - a standing grant with no signature does not cover an unattended run',
    fn: async () => {
      const { createJournal, createGrantStore } = require('../agent/persistence');
      const { traceOf } = require('./harness');
      const ws = tempWorkspace('unsigned-grant');
      const file = path.join(ws, 'grants.json');
      const store = () => createGrantStore({
        file, lock: path.join(ws, 'state.lock'), staleMs: 200, maxWaitMs: 400
      });
      const journal = () => createJournal({ file: path.join(ws, 'ledger.jsonl'), lock: path.join(ws, 'ledger.lock') });
      const first = createHarness({ horus: { journal: journal(), grantsStore: store() } });
      const params = { to: 'demo@example.com', subject: 's', body: 'b' };
      signGrantStanding(first.horus.kernel, {
        id: 'g-unsigned', capability: 'cap-u', actions: ['email.send'],
        params: { 'email.send': { to: { allow: ['demo@example.com'] }, subject: { any: true }, body: { any: true } } },
        budget: { maxUses: 3 }, expiresAt: new Date(Date.now() + 3600000).toISOString()
      });
      const honest = JSON.parse(fs.readFileSync(file, 'utf8'));
      a.equal(honest.grants.length, 1, 'the kernel wrote the grant');
      a.ok(honest.grants[0].signedBy, 'with the signature on it: ' + JSON.stringify(honest.grants[0].signedBy));

      // Same file, minus the record that a human signed it.
      delete honest.grants[0].signedBy;
      fs.writeFileSync(file, JSON.stringify(honest));
      const rebuilt = createHarness({ horus: { journal: journal(), grantsStore: store() } });
      a.equal(rebuilt.horus.kernel.listStandingGrants().length, 1, 'the grant still loads, so this is about the signature and not about loading');

      let refused = null;
      try {
        rebuilt.horus.kernel.authorize({
          taskId: 't-unsigned', agentId: 'agent-1', capability: 'cap-u',
          steps: [{ action: 'email.send', params }],
          provenance: traceOf([{ action: 'email.send' }])
        });
      } catch (err) { refused = err; }
      a.ok(refused && /HUMAN_SIGNATURE_REQUIRED|APPROVAL_REQUIRED/.test(String(refused.message)),
        'the unsigned grant covers nothing: ' + String(refused && refused.message));
      a.equal(rebuilt.calls.send, 0, 'and nothing was sent');

      // The signed grant in the same file is what the unattended run is allowed to rest on.
      const signedAgain = createHarness({ horus: { journal: journal(), grantsStore: store() } });
      const capsule = signAuthorize(signedAgain.horus.kernel, {
        taskId: 't-signed', agentId: 'agent-1', capability: 'cap-u',
        steps: [{ action: 'email.send', params }],
        provenance: traceOf([{ action: 'email.send' }])
      });
      a.equal(Boolean(capsule && capsule.id), true, 'a signed statement still issues the capsule');
    }
  },
  {
    name: 'HUMAN - a forged object cannot buy a standing grant, a capsule, or a send',
    fn: async () => {
      const h = createHarness();
      const forged = { kind: 'human', userId: 'user-wael' };
      const params = { to: 'demo@example.com', subject: 's', body: 'b' };
      const expiry = new Date(new Date(h.clock()).getTime() + 3600000).toISOString();

      let grantErr = null;
      try {
        h.horus.kernel.grantStandingGrant({
          id: 'g-self', capability: 'cap-self', actions: ['email.send'],
          params: { 'email.send': { to: { allow: ['demo@example.com'] }, subject: { any: true }, body: { any: true } } },
          budget: { maxUses: 3 }, expiresAt: expiry, authority: forged
        });
      } catch (err) { grantErr = err; }
      a.ok(grantErr && /HUMAN_SIGNATURE_REQUIRED/.test(String(grantErr.message)), 'the forged grant is refused: ' + String(grantErr && grantErr.message));
      a.equal(h.horus.kernel.listStandingGrants().length, 0, 'and no grant exists');

      let capsuleErr = null;
      try {
        h.horus.kernel.authorize({
          taskId: 't-self', agentId: 'agent-1', capability: 'cap-self',
          steps: [{ action: 'email.send', params }], authority: forged,
          provenance: [{ action: 'email.send', marked: [], taintedDestinations: [] }]
        });
      } catch (err) { capsuleErr = err; }
      // With the forged grant refused there is nothing to cover the step, so the capsule request stops
      // at the approval gate; without a forged grant it would stop at the signature. Either way the
      // object buys no capsule.
      a.ok(capsuleErr && /APPROVAL_REQUIRED|HUMAN_SIGNATURE_REQUIRED/.test(String(capsuleErr.message)), 'the forged capsule request is refused: ' + String(capsuleErr && capsuleErr.message));
      a.equal(h.calls.send, 0, 'nothing was sent');

      // The same three steps with signatures: the grant is signed, the capsule is issued under it,
      // and the send runs.
      signGrantStanding(h.horus.kernel, {
        id: 'g-real', capability: 'cap-real', actions: ['email.send'],
        params: { 'email.send': { to: { allow: ['demo@example.com'] }, subject: { any: true }, body: { any: true } } },
        budget: { maxUses: 3 }, expiresAt: expiry
      });
      const capsule = signAuthorize(h.horus.kernel, {
        taskId: 't-real', agentId: 'agent-1', capability: 'cap-real',
        steps: [{ action: 'email.send', params }],
        provenance: [{ action: 'email.send', marked: [], taintedDestinations: [] }]
      });
      const sent = await h.horus.gateway.execute({ capsule, action: 'email.send', params, idempotencyKey: 'k-real' });
      a.equal(sent.ok, true, 'the signed path runs: ' + JSON.stringify(sent).slice(0, 120));
      a.equal(h.calls.send, 1, 'and the send happened once');
    }
  }
];
