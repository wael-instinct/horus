'use strict';
// The round-2 review, finding by finding, for the six it called high. Each test here fails on the
// code as it was and passes on the fix, so the finding is pinned rather than described.
const fs = require('fs');
const os = require('os');
const path = require('path');
const a = require('./assert');
const port = require('../src/crypto-port');
const { canonical, sha256 } = require('../src/canonical');
const { createHarness, traceOf } = require('./harness');
const { createAgent } = require('../agent/agent');
const { buildTools } = require('../agent/tools');
const { createJournal, createGrantStore } = require('../agent/persistence');
const { createSmtpClient } = require('../agent/mailer.smtp');
const { createTestSmtpServer } = require('./fixtures/smtp-server');
const { humanKeyOptions, signGrantStanding } = require('./human');

const HUMAN = { kind: 'human', userId: 'user-wael' };
const SEND_A = { to: 'a@example.com', subject: 'one', body: 'first body' };
const SEND_B = { to: 'b@example.com', subject: 'two', body: 'second body' };

// The temp workspace is created and remembered by tests/tmp.js, which removes it on exit.
const tempWorkspace = require('./tmp').tempWorkspace;

function journalFor(workspace) {
  return createJournal({ file: path.join(workspace, 'ledger.jsonl'), lock: path.join(workspace, 'ledger.lock') });
}

function grantsStoreFor(file) {
  return createGrantStore({ file, lock: file + '.lock', staleMs: 200, maxWaitMs: 400 });
}

module.exports = [
  {
    // #3: createAgent handed back the key object it signs capsules with, so anything holding the
    // agent could mint its own capsule and the signature on every capsule meant nothing.
    name: 'REVIEW2 #3 - createAgent does not hand back the private signing key',
    fn: async () => {
      const ws = tempWorkspace('keys');
      const agent = createAgent(Object.assign({
authorityFactory: (registry, keys, stores) => require('../src/local-authority').createLocalAuthority({ registry, humanPublicKeyPem: keys.humanPublicKeyPem, humanKeyFingerprint: keys.humanKeyFingerprint, rotateJournal: stores.rotateJournal, journal: stores.journal }),         userId: 'user-wael', workspace: ws, out: () => {}, env: {}, mode: 'scripted', approval: null
      }, humanKeyOptions()));
      a.equal(agent.kernelKeys, undefined, 'no key object on the agent: ' + JSON.stringify(Object.keys(agent).filter((k) => /key/i.test(k))));
      const info = agent.kernelKeyInfo;
      a.ok(info && typeof info.fingerprint === 'string' && info.fingerprint.length > 0, 'the public fingerprint is still available');
      a.equal(info.privateKey, undefined, 'the private key object is not on it');
      a.equal(info.publicKey, undefined, 'and neither is the raw public key object');
      // The private half must not be reachable from the agent by any route the review could take.
      const seen = new Set();
      const walk = (value, depth) => {
        if (depth > 3 || value === null || typeof value !== 'object' || seen.has(value)) return;
        seen.add(value);
        for (const key of Object.keys(value)) {
          const child = value[key];
          if (key === 'privateKey' && child && typeof child === 'object' && child.type === 'private') {
            throw new Error('a private key object is reachable at agent.' + key);
          }
          walk(child, depth + 1);
        }
      };
      walk(agent, 0);
      a.ok(true, 'no private key object reachable from the agent');
    }
  },
  {
    // #4: files.read was R0 and resolved any path inside the workspace, and the kernel's private
    // key lives inside the workspace at state/kernel-key.pem.
    name: 'REVIEW2 #4 - no private key is ever written, and files.read refuses the state directory all the same',
    fn: async () => {
      const ws = tempWorkspace('state-read');
      // A real workspace with a real authority process, because the claim is about what the build
      // writes: the private key is generated in the authority and never written, so there is no
      // kernel-key.pem to read. That is the seam's whole point (design 4b), and this test used to
      // assert the opposite. The public half is on disk, which is what a verifier needs.
      createAgent(Object.assign({
        userId: 'user-wael', workspace: ws, out: () => {}, env: {}, mode: 'scripted', approval: null
      }, humanKeyOptions()));
      const privateKeyFile = path.join(ws, 'state', 'kernel-key.pem');
      a.equal(fs.existsSync(privateKeyFile), false, 'no private key file is written: ' + privateKeyFile);
      const stateDirFiles = fs.readdirSync(path.join(ws, 'state'));
      const privateKeys = stateDirFiles.filter((name) => {
        const full = path.join(ws, 'state', name);
        try { return fs.statSync(full).isFile() && /BEGIN (PRIVATE|ENCRYPTED PRIVATE) KEY/.test(fs.readFileSync(full, 'utf8')); } catch (err) { return false; }
      });
      a.equal(privateKeys.join(','), '', 'no file under state/ holds a private key: ' + privateKeys.join(','));
      const stateFile = path.join(ws, 'state', 'kernel-public.pem');
      a.ok(fs.existsSync(stateFile), 'the public half is persisted for a verifier: ' + stateFile);

      const tools = buildTools({
        workspace: ws,
        stateDir: path.join(ws, 'state'),
        search: { search: async () => ({ engine: 'test', results: [] }) },
        mailer: { send: async () => ({ response: 'ok', accepted: [] }) }
      });
      const read = tools.find((tool) => tool.action === 'files.read');
      let refused = null;
      try { read.handler({ path: 'state/kernel-public.pem' }); } catch (err) { refused = err; }
      a.ok(refused && /STATE_DIR_REFUSED/.test(String(refused.message)), 'a file under state/ is refused, key or not: ' + String(refused && refused.message));
      a.ok(refused && /state/i.test(String(refused.message)), 'and the error says which directory and why');

      let otherState = null;
      try { read.handler({ path: 'state/grants.json' }); } catch (err) { otherState = err; }
      a.ok(otherState && /STATE_DIR_REFUSED/.test(String(otherState.message)), 'every file under state/ is refused, not only the key: ' + String(otherState && otherState.message));

      // The lexical check compares the path as written, so a link inside the workspace that points
      // at state/ is spelled "link/kernel-key.pem" and would read the key. The guard resolves both
      // sides through the filesystem before it compares.
      fs.symlinkSync(path.join(ws, 'state'), path.join(ws, 'link'));
      let linkedDir = null;
      try { read.handler({ path: 'link/kernel-public.pem' }); } catch (err) { linkedDir = err; }
      a.ok(linkedDir && /STATE_DIR_REFUSED/.test(String(linkedDir.message)), 'a link to the state directory is refused: ' + String(linkedDir && linkedDir.message));

      fs.symlinkSync(stateFile, path.join(ws, 'keylink'));
      let linkedFile = null;
      try { read.handler({ path: 'keylink' }); } catch (err) { linkedFile = err; }
      a.ok(linkedFile && /STATE_DIR_REFUSED/.test(String(linkedFile.message)), 'a link straight to a state file is refused: ' + String(linkedFile && linkedFile.message));

      fs.symlinkSync(path.join(ws, 'not-there'), path.join(ws, 'dangling'));
      let dangling = null;
      try { read.handler({ path: 'dangling' }); } catch (err) { dangling = err; }
      a.ok(dangling && /SYMLINK_DANGLING/.test(String(dangling.message)), 'a dangling link is refused, not treated as a missing file: ' + String(dangling && dangling.message));

      fs.symlinkSync('/etc/passwd', path.join(ws, 'outside'));
      let outside = null;
      try { read.handler({ path: 'outside' }); } catch (err) { outside = err; }
      a.ok(outside && /PATH_OUTSIDE_WORKSPACE/.test(String(outside.message)), 'a link out of the workspace is refused: ' + String(outside && outside.message));

      // The write tool takes a path too, and a write through a link would land in the key directory.
      const write = tools.find((tool) => tool.action === 'files.write');
      fs.symlinkSync(path.join(ws, 'state'), path.join(ws, 'runs', 'state-link'));
      let writeRefused = null;
      try { write.handler({ path: 'runs/state-link/kernel-public.pem', content: 'overwritten' }); } catch (err) { writeRefused = err; }
      a.ok(writeRefused && /STATE_DIR_REFUSED/.test(String(writeRefused.message)), 'a write through a link into state/ is refused: ' + String(writeRefused && writeRefused.message));
      a.ok(fs.readFileSync(stateFile, 'utf8').length > 0 && !fs.readFileSync(stateFile, 'utf8').includes('overwritten'), 'the public key file is untouched');

      // A file outside state/ still reads, so the guard is about the directory and not about reading.
      fs.writeFileSync(path.join(ws, 'note.txt'), 'hello');
      a.equal(read.handler({ path: 'note.txt' }).data.text, 'hello', 'an ordinary workspace file still reads');
    }
  },
  {
    // #2: tracesFor invented a clean trace for every step the caller did not supply one for, so
    // PROVENANCE_REQUIRED was satisfied by a trace nobody computed and the ledger recorded the step
    // as traced.
    name: 'REVIEW2 #2 - a step that names a destination without a trace is refused, not traced clean',
    fn: async () => {
      const h = createHarness();
      const run = await h.horus.runTask({
        authority: h.authority, agentId: 'agent-1',
        steps: [{ action: 'email.send', params: SEND_A }],
        text: 'send the report'
      });
      a.equal(run.status, 'REJECTED', 'the run is refused: ' + JSON.stringify({ status: run.status, code: run.code }));
      a.ok(/PROVENANCE_REQUIRED/.test(String(run.code || '') + ' ' + String(run.reason || '')), 'and the refusal names the missing trace: ' + String(run.code || run.reason));
      a.equal(h.calls.send, 0, 'nothing was sent');

      // The ledger must not say the step was traced when no trace existed.
      const assessed = (await h.horus.ledger.list()).filter((e) => e.type === 'kernel.assessed');
      a.equal(assessed.length, 1, 'the plan was assessed once');
      const row = (assessed[0].data.steps || [])[0] || {};
      a.equal(row.traced, false, 'the ledger records the step as untraced: ' + JSON.stringify(row));
    }
  },
  {
    // #1: the spend found the covering grant on the file and checked covers() only, so a grants.json
    // edited between load and spend was spent. loadGrants validates against the chain; the spend did
    // not.
    name: 'REVIEW2 #1 - a grant widened on the file after load is not spent',
    fn: async () => {
      const ws = tempWorkspace('spend');
      const file = path.join(ws, 'grants.json');
      const h = createHarness({ horus: { journal: journalFor(ws), grantsStore: grantsStoreFor(file) } });
      const expiry = new Date(new Date(h.clock()).getTime() + 3600000).toISOString();
      signGrantStanding(h.horus.kernel, {
        id: 'g-spend', capability: 'cap-spend', actions: ['email.send'],
        params: { 'email.send': { to: { allow: ['a@example.com'] }, subject: { any: true }, body: { any: true } } },
        budget: { maxUses: 3 }, expiresAt: expiry
      });
      const honest = JSON.parse(fs.readFileSync(file, 'utf8'));
      a.equal(honest.grants.length, 1, 'the grant is on the file');

      // The owner's file, edited by whoever can write the workspace: the budget is widened.
      const edited = JSON.parse(JSON.stringify(honest));
      edited.grants[0].budget.maxUses = 999;
      fs.writeFileSync(file, JSON.stringify(edited));

      let refused = null;
      try {
        h.horus.kernel.authorize({
          taskId: 't-spend', agentId: 'agent-1', capability: 'cap-spend',
          steps: [{ action: 'email.send', params: SEND_A }],
          provenance: traceOf([{ action: 'email.send' }])
        });
      } catch (err) { refused = err; }
      a.ok(refused, 'the widened grant does not buy a capsule');
      a.ok(/APPROVAL_REQUIRED|SPEND|CHAIN/.test(String(refused && refused.message)), 'and the refusal says the spend was refused: ' + String(refused && refused.message));

      // The honest file still spends, so the check is about the edit and not about spending.
      fs.writeFileSync(file, JSON.stringify(honest));
      const capsule = h.horus.kernel.authorize({
        taskId: 't-honest', agentId: 'agent-1', capability: 'cap-spend',
        steps: [{ action: 'email.send', params: SEND_A }],
        provenance: traceOf([{ action: 'email.send' }])
      });
      a.equal(Boolean(capsule && capsule.id), true, 'the unedited grant still spends');
    }
  },
  {
    // #5: the gate looked its step up by action name, so two steps of one action showed the first
    // one's params twice and the human approved a hash of params the second step did not have.
    name: 'REVIEW2 #5 - two steps of one action are approved against their own params',
    fn: async () => {
      const ws = tempWorkspace('gate-index');
      const agent = createAgent(Object.assign({
authorityFactory: (registry, keys, stores) => require('../src/local-authority').createLocalAuthority({ registry, humanPublicKeyPem: keys.humanPublicKeyPem, humanKeyFingerprint: keys.humanKeyFingerprint, rotateJournal: stores.rotateJournal, journal: stores.journal }),         userId: 'user-wael', workspace: ws, out: () => {}, env: {}, mode: 'scripted', approval: null, lang: 'en'
      }, humanKeyOptions()));
      const item = agent.queue.add({
        runId: 'run-two', capability: null, lang: 'en', request: 'send two messages',
        steps: [
          { action: 'email.send', params: SEND_A, why: 'first', riskLevel: 'R3', approvalKind: 'EXPLICIT' },
          { action: 'email.send', params: SEND_B, why: 'second', riskLevel: 'R3', approvalKind: 'EXPLICIT' }
        ],
        provenance: traceOf([{ action: 'email.send' }, { action: 'email.send' }])
      });
      a.ok(item && item.id, 'the entry is queued');
      await agent.approveQueued(item.id, { authority: HUMAN, lang: 'en' });

      // The approval is bound to a hash of the params the kernel saw, so the hash is what says which
      // step the person agreed to.
      const granted = (await agent.horus.ledger.list())
        .filter((e) => e.type === 'approval.granted')
        .map((e) => e.data && e.data.paramsHash ? e.data.paramsHash : null);
      const wantA = sha256(canonical(SEND_A));
      const wantB = sha256(canonical(SEND_B));
      a.equal(granted.length, 2, 'two approvals were recorded: ' + JSON.stringify(granted));
      a.equal(granted[0], wantA, 'the first approval is bound to the first step\'s params');
      a.equal(granted[1], wantB, 'the second approval is bound to the second step\'s params, not the first\'s');
    }
  },
  {
    // #6: the client upgraded only when the server advertised STARTTLS and otherwise carried on to
    // AUTH in plaintext.
    name: 'REVIEW2 #6 - SMTP refuses to send credentials or mail when TLS was never established',
    fn: async () => {
      const smtp = await createTestSmtpServer({ tls: false });
      try {
        const client = createSmtpClient({
          host: '127.0.0.1', port: smtp.port, secure: false, timeoutMs: 3000,
          user: 'user@test.local', pass: 'the-password'
        });
        let refused = null;
        try {
          await client.send({
            from: 'user@test.local', to: 'someone@example.com',
            raw: 'Subject: hi\r\n\r\nbody\r\n'
          });
        } catch (err) { refused = err; }
        a.ok(refused && /SMTP_TLS_REQUIRED/.test(String(refused.message)), 'the send is refused: ' + String(refused && refused.message));
        a.equal(smtp.state.auth.length, 0, 'the password was never offered: ' + JSON.stringify(smtp.state.auth));
        a.equal(smtp.state.messages.length, 0, 'and no message was delivered');
      } finally {
        await smtp.close();
      }
    }
  }
];
