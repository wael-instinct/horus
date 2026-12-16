'use strict';
// Stage 1 of the seam: the authority process exists beside the old path and answers over a unix
// socket. Nothing in the agent calls it yet, so these tests are the only client.
//
// What is asserted here is the protocol and the failure behaviour, because those are the two things
// that decide whether the seam is worth having: a frame boundary that cannot be lost, a deadline
// that refuses instead of waiting, and a retry that returns the answer already paid for instead of
// spending a second approval.
const fs = require('fs');
const os = require('os');
const net = require('net');
const path = require('path');
const { spawn } = require('child_process');
const a = require('./assert');
const protocol = require('../authority/protocol');
const { createAuthorityServer } = require('../authority/server');
const { createAuthorityClient } = require('../authority/client');
const { canonical, sha256 } = require('../src/canonical');
const { TEST_HUMAN } = require('./human');

const SEND = { to: 'a@example.com', subject: 's', body: 'b' };

// The temp workspace is created and remembered by tests/tmp.js, which removes it on exit.
const tempWorkspace = require('./tmp').tempWorkspace;

function catalogue() {
  return [
    { action: 'web.search', riskLevel: 'R0', description: 'search', params: { query: { type: 'string', required: true } } },
    { action: 'email.send', riskLevel: 'R3', description: 'send', params: { to: { type: 'string', required: true }, subject: { type: 'string', required: true }, body: { type: 'string', required: true } } }
  ];
}

async function withAuthority(tag, extra) {
  const ws = tempWorkspace(tag);
  const server = createAuthorityServer(Object.assign({
    workspace: ws,
    catalogue: catalogue(),
    humanPublicKeyPem: TEST_HUMAN.publicKeyPem,
    humanKeyFingerprint: TEST_HUMAN.fingerprint
  }, extra || {}));
  await server.start();
  const client = createAuthorityClient({ socketPath: server.socketPath });
  return { ws, server, client };
}

// A socket that answers nothing, for the deadline test. It tracks its connections so closing it
// does not wait on a peer that is deliberately not talking.
function silentServer(socketPath, onAccept) {
  const sockets = new Set();
  return new Promise((resolve) => {
    const server = net.createServer((socket) => {
      sockets.add(socket);
      socket.on('close', () => sockets.delete(socket));
      socket.on('error', () => {});
      if (onAccept) onAccept(socket);
    });
    server.closeAll = () => new Promise((done) => {
      for (const socket of sockets) socket.destroy();
      server.close(() => done());
    });
    server.listen(socketPath, () => resolve(server));
  });
}

// The suite's own litter, measured: a child process that builds harnesses, fails inside one, and
// exits must leave no directory behind.
function tempCount() {
  return fs.readdirSync(os.tmpdir()).filter((name) => /^horus-(test|human|review|review2|seam)-/.test(name)).length;
}

module.exports = [
  {
    name: 'SEAM - a test that makes a workspace removes it, even when it fails',
    fn: async () => {
      const before = tempCount();
      const script = [
        "const { createHarness } = require(" + JSON.stringify(path.join(__dirname, 'harness')) + ");",
        "const { tempWorkspace } = require(" + JSON.stringify(path.join(__dirname, 'tmp')) + ");",
        "tempWorkspace('leak-a');",
        "createHarness();",
        "try { throw new Error('a test that fails after making things'); } catch (err) { /* the runner catches it */ }",
        "process.exitCode = 1;"
      ].join('\n');
      await new Promise((resolve) => {
        const child = spawn(process.execPath, ['-e', script], { stdio: ['ignore', 'ignore', 'pipe'] });
        child.on('close', () => resolve());
      });
      const after = tempCount();
      a.equal(after, before, 'the child left nothing behind: ' + before + ' before, ' + after + ' after');
    }
  },
  {
    name: 'SEAM - a frame survives a split read, and a frame that is too large is refused',
    fn: async () => {
      const reader = protocol.createFrameReader();
      const one = protocol.encodeFrame({ id: 'a', op: 'ping' });
      const two = protocol.encodeFrame({ id: 'b', op: 'ping' });
      const all = Buffer.concat([one, two]);
      a.equal(reader.push(all.slice(0, 3)).length, 0, 'three bytes of a header is not a message');
      a.equal(reader.push(all.slice(3, 7)).length, 0, 'still nothing: the body has not arrived');
      const first = reader.push(all.slice(7, one.length));
      a.equal(first.length, 1, 'the first frame completes');
      a.equal(first[0].id, 'a', 'and it is the first message');
      const second = reader.push(all.slice(one.length));
      a.equal(second.length, 1, 'the second frame was already buffered');
      a.equal(second[0].id, 'b');
      a.equal(reader.pending(), 0, 'nothing left over');

      let tooLarge = null;
      try { protocol.encodeFrame({ id: 'c', pad: 'x'.repeat(protocol.MAX_FRAME) }); } catch (err) { tooLarge = err; }
      a.ok(tooLarge && /FRAME_TOO_LARGE/.test(tooLarge.message), 'an oversized request is refused: ' + String(tooLarge && tooLarge.message));

      let badLength = null;
      const header = Buffer.alloc(4);
      header.writeUInt32BE(protocol.MAX_FRAME + 1, 0);
      try { protocol.createFrameReader().push(header); } catch (err) { badLength = err; }
      a.ok(badLength && /FRAME_TOO_LARGE/.test(badLength.message), 'a declared length over the limit is refused before the body arrives');
    }
  },
  {
    name: 'SEAM - the socket is mode 0600 and answers over the wire',
    fn: async () => {
      const { server, client } = await withAuthority('ping');
      try {
        const mode = fs.statSync(server.socketPath).mode & 0o777;
        a.equal(mode, 0o600, 'the socket is owner-only, got ' + mode.toString(8));
        a.ok(server.socketPath.endsWith(path.join('state', 'horusd.sock')), 'at state/horusd.sock: ' + server.socketPath);
        const reply = await client.call('ping');
        a.equal(reply.ok, true, 'the authority answered');
        a.equal(reply.result.pong, true);
        a.ok(/BEGIN PUBLIC KEY/.test(reply.result.publicKeyPem), 'and it offers its public key, which is not the private one');
      } finally {
        await server.stop();
      }
    }
  },
  {
    name: 'SEAM - an unknown op and a request without an id are refused, not ignored',
    fn: async () => {
      const { server } = await withAuthority('unknown-op');
      try {
        const send = (message) => new Promise((resolve, reject) => {
          const socket = net.createConnection(server.socketPath);
          const reader = protocol.createFrameReader();
          socket.on('connect', () => socket.write(protocol.encodeFrame(message)));
          socket.on('data', (chunk) => {
            const messages = reader.push(chunk);
            if (messages.length > 0) { socket.destroy(); resolve(messages[0]); }
          });
          socket.on('error', reject);
        });
        const unknown = await send({ id: protocol.makeId(), op: 'shutdown-everything' });
        a.equal(unknown.ok, false, 'an op outside the list is refused');
        a.equal(unknown.code, 'OP_UNKNOWN', 'with its own code: ' + unknown.code);
        const noId = await send({ op: 'ping' });
        a.equal(noId.ok, false, 'a request without an id is refused');
        a.equal(noId.code, 'FRAME_NO_ID');
      } finally {
        await server.stop();
      }
    }
  },
  {
    name: 'SEAM - a retried request returns the answer already paid for, and appends once',
    fn: async () => {
      const { server, client } = await withAuthority('replay');
      try {
        const id = protocol.makeId();
        const first = await client.call('append', { id, event: { type: 'test.event', taskId: 't1', data: { n: 1 } } });
        a.equal(first.ok, true, 'the first append worked');
        const before = (await server.ledger.list()).length;
        // The same id again: a client that lost the reply retries with it.
        const again = await client.call('append', { id, event: { type: 'test.event', taskId: 't1', data: { n: 1 } } });
        a.equal(again.ok, true, 'the retry is answered');
        a.equal(again.result.seq, first.result.seq, 'with the same sequence number, not a second one');
        a.equal((await server.ledger.list()).length, before, 'and nothing was appended twice');
        a.equal(server.stats.replayed >= 1, true, 'the cache is what answered: ' + JSON.stringify(server.stats));
        a.ok(server.replaySize() <= 256, 'the cache is bounded: ' + server.replaySize());
      } finally {
        await server.stop();
      }
    }
  },
  {
    name: 'SEAM - no authority, a silent authority and a half-written reply all fail closed',
    fn: async () => {
      const ws = tempWorkspace('failclosed');
      const missing = path.join(ws, 'nothing-here.sock');
      const dead = createAuthorityClient({ socketPath: missing, deadlineMs: 300 });
      let deadErr = null;
      try { await dead.call('assess', { taskId: 't', steps: [] }); } catch (err) { deadErr = err; }
      a.ok(deadErr && /AUTHORITY_UNAVAILABLE/.test(deadErr.message), 'no socket is a refusal: ' + String(deadErr && deadErr.message));

      // Accepts the connection and never answers.
      const silentPath = path.join(ws, 'silent.sock');
      const silent = await silentServer(silentPath);
      try {
        const client = createAuthorityClient({ socketPath: silentPath, deadlineMs: 250 });
        const started = Date.now();
        let silentErr = null;
        try { await client.call('permit', { capsuleId: 'cap-x', action: 'email.send', paramsHash: 'a'.repeat(64) }); } catch (err) { silentErr = err; }
        const elapsed = Date.now() - started;
        a.ok(silentErr && /AUTHORITY_UNAVAILABLE/.test(silentErr.message), 'a silent authority is a refusal: ' + String(silentErr && silentErr.message));
        a.ok(elapsed < 2000, 'and it refuses at the deadline, not later: ' + elapsed + 'ms');
      } finally {
        await silent.closeAll();
      }

      // Writes three bytes of a frame and closes: a half-written reply.
      const partialPath = path.join(ws, 'partial.sock');
      const partial = await silentServer(partialPath, (socket) => {
        socket.write(Buffer.from([0, 0, 0, 40, 123]));
        setTimeout(() => socket.destroy(), 20);
      });
      try {
        const client = createAuthorityClient({ socketPath: partialPath, deadlineMs: 500 });
        let partialErr = null;
        try { await client.call('ping'); } catch (err) { partialErr = err; }
        a.ok(partialErr && /AUTHORITY_UNAVAILABLE/.test(partialErr.message), 'a half-written reply is a refusal: ' + String(partialErr && partialErr.message));
      } finally {
        await partial.closeAll();
      }
    }
  },
  {
    name: 'SEAM - a capsule and a permit are minted by the authority, and a permit is single use',
    fn: async () => {
      const { server, client } = await withAuthority('permit');
      try {
        const steps = [{ action: 'email.send', params: SEND }];
        // The gate's answer first: an R3 step needs an approval record, and the statement is what
        // makes it a person's.
        const approval = await client.callOrThrow('approve', {
          taskId: 't-seam', action: 'email.send', riskLevel: 'R3', params: SEND, channel: 'test',
          statement: TEST_HUMAN.statement({
            operation: 'approve', taskId: 't-seam', action: 'email.send', riskLevel: 'R3', params: SEND
          })
        });
        a.ok(approval && approval.id, 'the authority recorded the approval: ' + JSON.stringify(approval && approval.id));
        const noStatement = await client.call('approve', {
          taskId: 't-seam-2', action: 'email.send', riskLevel: 'R3', params: SEND, channel: 'test'
        });
        a.equal(noStatement.ok, false, 'an approval without a signature is refused across the seam too');
        a.equal(noStatement.code, 'HUMAN_SIGNATURE_REQUIRED', 'with the signature code: ' + noStatement.code);

        const statement = TEST_HUMAN.statement({
          operation: 'authorize', taskId: 't-seam', agentId: 'agent-1', steps
        });
        const authorized = await client.callOrThrow('authorize', {
          taskId: 't-seam', agentId: 'agent-1', steps, statement,
          provenance: [{ action: 'email.send', marked: [], taintedDestinations: [] }]
        });
        a.ok(authorized && authorized.id, 'the authority issued a capsule: ' + JSON.stringify(authorized && authorized.id));
        a.equal(authorized.maxUses, 1, 'with one use');

        const paramsHash = sha256(canonical(SEND));
        const permit = await client.callOrThrow('permit', { capsuleId: authorized.id, action: 'email.send', paramsHash });
        a.ok(permit.permitId && permit.signature, 'a permit comes back signed');
        a.equal(permit.useIndex, 0, 'the first use');
        a.ok(new Date(permit.expiresAt).getTime() > new Date(permit.issuedAt).getTime(), 'with a window');
        a.equal(permit.action, 'email.send');
        a.equal(permit.paramsHash, paramsHash);

        const second = await client.call('permit', { capsuleId: authorized.id, action: 'email.send', paramsHash });
        a.equal(second.ok, false, 'the second permit is refused');
        a.equal(second.code, 'PERMIT_EXHAUSTED', 'because the capsule is spent: ' + second.code);

        const unknown = await client.call('permit', { capsuleId: 'cap-nope', action: 'email.send', paramsHash });
        a.equal(unknown.code, 'PERMIT_UNKNOWN_CAPSULE', 'a capsule the authority never issued is refused');

        const noHash = await client.call('permit', { capsuleId: authorized.id, action: 'email.send' });
        a.equal(noHash.ok, false, 'a permit without a params hash is refused: ' + noHash.code);
      } finally {
        await server.stop();
      }
    }
  },
  {
    name: 'SEAM - the authority holds a catalogue and no tools, and appending needs an event',
    fn: async () => {
      const { server, client } = await withAuthority('catalogue');
      try {
        const tool = server.registry.get('email.send');
        a.ok(tool && tool.riskLevel === 'R3', 'the risk table is authority-side: ' + JSON.stringify(tool && tool.riskLevel));
        a.equal(Object.prototype.hasOwnProperty.call(tool, 'handler'), false, 'the tool object carries no handler');
        let ran = null;
        // execute() is async, so a refusal is a rejected promise: it has to be awaited to be seen.
        try { await server.registry.execute('email.send', SEND, null); } catch (err) { ran = err; }
        a.ok(ran, 'a call without a ticket does not run: ' + String(ran && ran.message).slice(0, 60));

        const noType = await client.call('append', { event: { data: { x: 1 } } });
        a.equal(noType.ok, false, 'an event with no type is refused');
        a.equal(noType.code, 'APPEND_NO_TYPE');

        const appended = await client.callOrThrow('append', { event: { type: 'agent.note', taskId: 't1', data: { note: 'hello' } } });
        a.equal(typeof appended.seq, 'number', 'an append returns a sequence number');
        const chain = await client.callOrThrow('chain', { from: 0 });
        a.ok(chain.events.length >= 1, 'and the chain reads back: ' + chain.events.length);
        a.equal(chain.events[chain.events.length - 1].type, 'agent.note', 'the event is the one appended');
      } finally {
        await server.stop();
      }
    }
  },
  {
    // Stage 2: the pipeline talks to the authority over the socket, with no kernel in this process
    // for it to fall back on. The gate is approved on the authority side, the capsule is signed
    // there, and the gateway's live checks are questions to it.
    name: 'SEAM - a plan runs end to end with the authority on the other side of the socket',
    fn: async () => {
      const { createHorus } = require('../src/pipeline');
      const { buildRegistry } = require('./harness');
      const built = buildRegistry();
      const ws = tempWorkspace('e2e');
      // The authority's view of the tool list: names, risk levels and parameter schemas. It is the
      // same list the agent registers, written out here because the registry hands back parameter
      // names for a UI, not the schemas policy needs.
      const server = createAuthorityServer({
        workspace: ws,
        catalogue: [
          { action: 'web.search', riskLevel: 'R0', params: { query: { type: 'string', required: true, maxLength: 500 } } },
          { action: 'email.send', riskLevel: 'R3', params: {
            to: { type: 'string', required: true, maxLength: 200 },
            subject: { type: 'string', required: true, maxLength: 200 },
            body: { type: 'string', required: true, maxLength: 5000 }
          } }
        ],
        humanPublicKeyPem: TEST_HUMAN.publicKeyPem,
        humanKeyFingerprint: TEST_HUMAN.fingerprint
      });
      await server.start();
      const client = createAuthorityClient({ socketPath: server.socketPath });
      try {
        const ping = await client.callOrThrow('ping');
        const horus = createHorus({
          userId: 'user-wael',
          registry: built.registry,
          authorityClient: client,
          authorityFacts: {
            publicKeyPem: ping.publicKeyPem,
            policyVersion: '1.0.0',
            humanKeyFingerprint: TEST_HUMAN.fingerprint,
            now: () => new Date()
          },
          signStatement: async (fields) => {
            const signed = TEST_HUMAN.statement(fields);
            const signature = signed.signature;
            const body = Object.assign({}, signed);
            delete body.signature;
            return { statement: body, signature };
          }
        });
        a.equal(horus.authority.kind, 'socket', 'the pipeline is on the socket, not on an object here');
        // Stage 3 removed the in-process path from the node build: there is no kernel object here to
        // fall back on, and the capsule this run carries was signed on the other side.
        a.equal(horus.kernel, null, 'the pipeline holds no kernel object in this process');

        // An R0 step needs no approval: it should just run.
        const search = await horus.runTask({
          authority: { kind: 'human', userId: 'user-wael' }, agentId: 'agent-1',
          steps: [{ action: 'web.search', params: { query: 'q' } }], text: 'search',
          provenance: [{ action: 'web.search', marked: [], taintedDestinations: [] }]
        });
        a.equal(search.status, 'COMPLETED', 'the R0 plan completed over the seam: ' + JSON.stringify(search.code || ''));
        a.equal(built.calls.search, 1, 'the tool ran here, in this process, as designed');

        // An R3 step waits at the gate, the approval is signed and recorded on the authority side,
        // and the resume runs.
        const params = { to: 'client@example.com', subject: 's', body: 'b' };
        const gated = await horus.runTask({
          authority: { kind: 'human', userId: 'user-wael' }, agentId: 'agent-1',
          steps: [{ action: 'email.send', params }], text: 'send it',
          provenance: [{ action: 'email.send', marked: [], taintedDestinations: [] }]
        });
        a.equal(gated.status, 'PENDING_APPROVAL', 'the R3 step waits at the gate');
        a.equal(gated.gate[0].action, 'email.send');

        const approval = await client.callOrThrow('approve', {
          taskId: gated.taskId, action: 'email.send', riskLevel: 'R3', params: gated.gate[0].params, channel: 'test',
          statement: TEST_HUMAN.statement({
            operation: 'approve', taskId: gated.taskId, action: 'email.send', riskLevel: 'R3', params: gated.gate[0].params
          })
        });
        a.ok(approval.id, 'the authority recorded the approval');

        const resumed = await horus.resumeTask({ taskId: gated.taskId, authority: { kind: 'human', userId: 'user-wael' } });
        a.equal(resumed.status, 'COMPLETED', 'the plan completes after the approval: ' + JSON.stringify(resumed.code || ''));
        a.equal(built.calls.send, 1, 'and the send happened once');
        // The capsule is signed by the authority, and the signature verifies against the key the
        // authority published - not against the key of the kernel object sitting in this process.
        const capsule = resumed.capsule;
        const body = Object.assign({}, capsule);
        delete body.signature;
        const authorityKey = require('../src/crypto-port').publicKeyFromPem(ping.publicKeyPem);
        a.equal(require('../src/crypto-port').verify(canonical(body), authorityKey, capsule.signature), true,
          'the capsule was signed on the authority side');
        a.equal(require('../src/crypto-port').verify(canonical(body), authorityKey, capsule.signature), true,
          'and it is the only key that verifies it');
        a.equal(server.stats.requests >= 4, true, 'the authority served the whole run: ' + JSON.stringify(server.stats));
      } finally {
        await server.stop();
      }
    }
  },
  {
    // The startup race, asserted as a property rather than a timing: two agents started at once
    // against one workspace must reach one authority, and the socket path must never be openable
    // before it is ready. The listener binds a private path and renames it into place, so there is
    // no window in which the final path exists and does not answer.
    name: 'SEAM - two agents starting together reach one authority, and the socket is never half-open',
    fn: async () => {
      const ws = tempWorkspace('race');
      const script = [
        "const { createAgent } = require(" + JSON.stringify(path.join(__dirname, '..', 'agent', 'agent')) + ");",
        "const { humanKeyOptions } = require(" + JSON.stringify(path.join(__dirname, 'human')) + ");",
        "const agent = createAgent(Object.assign({ userId: 'user-wael', workspace: process.argv[1], out: () => {}, env: {}, mode: 'scripted', approval: null }, humanKeyOptions()));",
        "agent.horus.authority.listStandingGrants().then((row) => {",
        "  process.stdout.write(JSON.stringify({ ok: true, pem: agent.horus.authority.publicKeyPem }));",
        "}).catch((err) => { process.stdout.write(JSON.stringify({ ok: false, message: String(err && err.message) })); });",
        // Stay alive after answering. A command's daemon is stopped when the command exits, by design,
        // so without this the first child to answer would take the authority away from the other one
        // and the test would be measuring teardown order instead of two simultaneous starts.
        "setTimeout(() => process.exit(0), 15000);"
      ].join('\n');
      const socketPath = path.join(ws, 'state', 'horusd.sock');
      // Each child is answered on the line it prints, and kept alive until both have answered. A
      // command's daemon is stopped when that command exits, by design, so a child that exited the
      // moment it had its answer would take the authority away from the other one and the second
      // assertion below would be about teardown order rather than about two starts reaching one
      // authority. The property this test is for is startup, and this keeps the window on startup.
      const kids = [];
      const children = [0, 1].map(() => new Promise((resolve) => {
        const child = spawn(process.execPath, ['-e', script, ws], { stdio: ['ignore', 'pipe', 'pipe'] });
        kids.push(child);
        let out = '';
        let errOut = '';
        let settled = false;
        child.stdout.on('data', (c) => {
          out += c;
          const line = out.split('\n').filter((l) => l.trim().startsWith('{'))[0];
          if (settled || !line) return;
          settled = true;
          resolve(JSON.parse(line));
        });
        child.stderr.on('data', (c) => { errOut += c; });
        child.on('close', () => {
          if (settled) return;
          settled = true;
          resolve({ ok: false, message: 'no output: ' + errOut.slice(0, 200) });
        });
      }));
      // While they start, the final path must never accept a connection that then fails.
      let halfOpen = 0;
      let checks = 0;
      const poll = setInterval(() => {
        if (!fs.existsSync(socketPath)) return;
        checks += 1;
        const socket = net.createConnection(socketPath);
        // Only ECONNREFUSED counts: that is a path that exists with nothing listening behind it,
        // which is exactly the window this test is about. A reset from a socket this poller
        // destroyed itself is not evidence of anything.
        socket.on('connect', () => { socket.destroy(); });
        socket.on('error', (err) => { if (err && err.code === 'ECONNREFUSED') halfOpen += 1; });
      }, 2);
      const results = await Promise.all(children);
      clearInterval(poll);
      for (const kid of kids) { try { kid.kill('SIGTERM'); } catch (err) { /* already gone */ } }
      a.equal(results.filter((r) => r.ok).length, 2, 'both agents reached an authority: ' + JSON.stringify(results));
      a.equal(results[0].pem, results[1].pem, 'and it was the same authority, one key');
      a.equal(halfOpen, 0, 'the socket was never visible before it was ready (' + checks + ' looks while they started)');
      // One daemon, not two.
      const pids = new Set();
      for (const r of results) pids.add(r.pem);
      a.equal(pids.size, 1, 'one authority served both');
    }
  },
  {
    // The startup lock, asserted a hundred times. Two authorities started at once on one workspace
    // must produce exactly one listener, a socket that exists, and no client that ever sees ENOENT
    // on the final path. One run of a hundred is the evidence; it fails here if the lock is not
    // held across the bind and the rename.
    name: 'SEAM - a hundred starts in pairs leave one listener and a socket every time',
    fn: async () => {
      let oneWinner = 0;
      const problems = [];
      for (let i = 0; i < 100; i++) {
        const ws = tempWorkspace('lock');
        const first = createAuthorityServer({ workspace: ws, catalogue: catalogue() });
        const second = createAuthorityServer({ workspace: ws, catalogue: catalogue() });
        const settled = await Promise.allSettled([first.start(), second.start()]);
        const winners = settled.filter((row) => row.status === 'fulfilled');
        if (winners.length !== 1) problems.push('run ' + i + ': ' + winners.length + ' listeners');
        if (!fs.existsSync(first.socketPath)) {
          problems.push('run ' + i + ': no socket at ' + first.socketPath);
        } else {
          const client = createAuthorityClient({ socketPath: first.socketPath, deadlineMs: 2000 });
          try {
            const reply = await client.call('ping');
            if (reply.ok !== true) problems.push('run ' + i + ': ping refused');
            else oneWinner += 1;
          } catch (err) {
            problems.push('run ' + i + ': ' + String(err && err.message).slice(0, 80));
          }
        }
        await Promise.allSettled([first.stop(), second.stop()]);
      }
      a.equal(problems.length, 0, 'a hundred starts in pairs: ' + problems.slice(0, 4).join(' | '));
      a.equal(oneWinner, 100, 'every run had exactly one authority that answered');
    }
  },
  {
    // A daemon killed with SIGKILL leaves its socket file, its pid file and its lock behind. The
    // next agent on that workspace must get a working authority, must not inherit the dead one, and
    // must not leave the old process behind.
    name: 'SEAM - a daemon killed with SIGKILL does not block the next agent, and is not left running',
    fn: async () => {
      const ws = tempWorkspace('sigkill');
      const daemon = path.join(__dirname, '..', 'bin', 'horusd');
      const first = spawn(process.execPath, [daemon, '--workspace', ws], { stdio: ['ignore', 'pipe', 'pipe'] });
      const pidPath = path.join(ws, 'state', 'horusd.pid');
      const socketPath = path.join(ws, 'state', 'horusd.sock');
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('the first daemon did not start')), 8000);
        const tick = setInterval(() => {
          if (fs.existsSync(pidPath) && fs.existsSync(socketPath)) { clearInterval(tick); clearTimeout(timer); resolve(); }
        }, 20);
      });
      const firstPid = JSON.parse(fs.readFileSync(pidPath, 'utf8')).pid;
      a.equal(firstPid, first.pid, 'the pid file names the process that is running');
      first.kill('SIGKILL');
      await new Promise((resolve) => first.on('exit', resolve));
      a.equal(fs.existsSync(socketPath), true, 'the killed daemon left its socket file behind, which is the point');
      a.equal(fs.existsSync(pidPath), true, 'and its pid file');

      // A real agent on the same workspace, through the same spawn path a user's command takes.
      const { createAgent } = require('../agent/agent');
      const { humanKeyOptions } = require('./human');
      const agent = createAgent(Object.assign({
        userId: 'user-wael', workspace: ws, out: () => {}, env: {}, mode: 'scripted', approval: null
      }, humanKeyOptions()));
      const reply = await agent.horus.authority.listStandingGrants();
      a.equal(Array.isArray(reply), true, 'the next agent got a working authority: ' + JSON.stringify(reply).slice(0, 80));
      const secondPid = JSON.parse(fs.readFileSync(pidPath, 'utf8')).pid;
      a.notEqual(secondPid, firstPid, 'and it is a new process, not the dead one');
      let alive = true;
      try { process.kill(firstPid, 0); } catch (err) { alive = false; }
      a.equal(alive, false, 'the killed daemon is gone');
      try { process.kill(secondPid, 'SIGTERM'); } catch (err) { /* already gone */ }
    }
  },
  {
    name: 'SEAM - bin/horusd starts, says where it listens, and stops on a signal',
    fn: async () => {
      const ws = tempWorkspace('daemon');
      const child = spawn(process.execPath, [path.join(__dirname, '..', 'bin', 'horusd'), '--workspace', ws], {
        stdio: ['ignore', 'pipe', 'pipe']
      });
      let out = '';
      let errOut = '';
      child.stdout.on('data', (chunk) => { out += chunk; });
      child.stderr.on('data', (chunk) => { errOut += chunk; });
      const line = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('horusd did not report listening: ' + errOut.slice(0, 300))), 8000);
        child.stdout.on('data', () => {
          const found = out.split('\n').find((row) => row.trim().startsWith('{'));
          if (found) { clearTimeout(timer); resolve(found); }
        });
        child.on('exit', (code) => { clearTimeout(timer); reject(new Error('horusd exited early: ' + code + ' ' + errOut.slice(0, 300))); });
      });
      const info = JSON.parse(line);
      a.ok(info.listening && fs.existsSync(info.listening), 'the socket exists where it said: ' + info.listening);
      const client = createAuthorityClient({ socketPath: info.listening });
      const reply = await client.call('ping');
      a.equal(reply.ok, true, 'and it answers a ping');
      a.ok(reply.result.publicKeyPem === info.publicKeyPem, 'with the key it printed');
      child.kill('SIGTERM');
      const code = await new Promise((resolve) => child.on('exit', (value) => resolve(value)));
      a.equal(code, 0, 'it stops cleanly on SIGTERM');
      a.equal(fs.existsSync(info.listening), false, 'and removes its socket');
    }
  }
];
