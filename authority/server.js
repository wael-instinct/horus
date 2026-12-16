'use strict';
// The authority process: the kernel, the policy, the risk table, the ledger and AOCS, behind a
// unix socket. Nothing in the agent process holds the signing key once this is the only authority.
//
// The design this implements is docs/isolation-design.md. What it deliberately does not do is run
// tools: the registry here is a catalogue of action names, risk levels and parameter schemas, with
// no handlers, because the tools run where the files are. A handler registered here throws, so an
// authority that ever tries to run one fails loudly instead of quietly doing the agent's work.
const net = require('net');
const fs = require('fs');
const path = require('path');

const protocol = require('./protocol');
const { createLedger } = require('../src/ledger');
const { createToolRegistry } = require('../src/registry');
const { createPolicyEngine } = require('../src/policy');
const { createRiskEngine } = require('../src/risk');
const { createAuthorityKernel } = require('../src/kernel');
const { createAocs } = require('../src/aocs');

const SOCKET_NAME = 'horusd.sock';
const REPLAY_CACHE_SIZE = 256;

function noHandler(action) {
  return function () {
    throw new Error('AUTHORITY_HAS_NO_TOOLS: the authority does not run ' + action + '; tools run in the agent process');
  };
}

// A registry built from a catalogue: the same action names, risk levels and schemas the agent's
// registry has, with a handler that refuses. Policy and risk read it; nothing executes through it.
function catalogueRegistry(catalogue) {
  const registry = createToolRegistry();
  for (const def of catalogue || []) {
    registry.register({
      action: def.action,
      riskLevel: def.riskLevel,
      description: def.description || '',
      params: def.params || {},
      handler: noHandler(def.action)
    });
  }
  registry.seal();
  return registry;
}

function errorResponse(id, err) {
  const code = (err && err.code) || (/^([A-Z_]{3,}):/.exec(String(err && err.message)) || [])[1] || 'AUTHORITY_ERROR';
  return {
    id,
    ok: false,
    code,
    message: String(err && err.message ? err.message : err),
    // The kernel's refusal codes carry data the agent needs to act (which steps are missing an
    // approval), so it travels with the refusal rather than being re-derived on the other side.
    missing: err && err.missing ? err.missing : undefined
  };
}

function createAuthorityServer(opts) {
  const options = opts || {};
  if (!options.workspace) throw new Error('createAuthorityServer: workspace required');
  const workspace = path.resolve(options.workspace);
  const stateDir = options.stateDir || path.join(workspace, 'state');
  const socketPath = options.socketPath || path.join(stateDir, SOCKET_NAME);
  const now = options.now || (() => new Date());

  fs.mkdirSync(stateDir, { recursive: true });
  // The private key is made in this process and never written (design 4b). The public half is
  // persisted so anything that needs to verify what the authority signed can read it without a
  // round trip: the anchor check, an export, and a second process that outlives this one.
  const publicKeyPath = path.join(stateDir, 'kernel-public.pem');

  const registry = options.registry || catalogueRegistry(options.catalogue);
  const ledger = options.ledger || createLedger({ now, journal: options.journal || null });
  const policy = options.policy || createPolicyEngine({ registry, constitution: options.constitution });
  const risk = options.risk || createRiskEngine({ registry, overrides: options.riskOverrides });
  const kernel = options.kernel || createAuthorityKernel({
    ledger, registry, policy, risk,
    userId: options.userId || 'user-wael',
    now,
    ttlMs: options.capsuleTtlMs,
    keys: options.keys,
    grantsStore: options.grantsStore || null,
    approvalsStore: options.approvalsStore || null,
    stateTransaction: options.stateTransaction || null,
    nonceStore: options.nonceStore || null,
    humanPublicKeyPem: options.humanPublicKeyPem || null,
    humanKeyFingerprint: options.humanKeyFingerprint || null
  });
  const aocs = options.aocs || createAocs({ ledger, kernel, now });

  // The replay cache. A caller that loses a reply retries with the same id; the answer it gets is
  // the answer it already paid for, not a second approval. Bounded, oldest out first, because an
  // unbounded cache of anything is a memory leak with a nicer name.
  const replay = new Map();
  const stats = { requests: 0, refused: 0, replayed: 0 };

  function remember(id, response) {
    replay.set(id, response);
    while (replay.size > REPLAY_CACHE_SIZE) {
      const oldest = replay.keys().next().value;
      replay.delete(oldest);
    }
    return response;
  }

  // Every op is one function over the kernel. No op reaches the filesystem itself: the kernel and
  // the ledger own that, which is why the authority can be handed a journal and a grants store.
  const handlers = {
    // What this authority restored when it started is part of what it is: a caller asking "did
    // the grant survive the restart" cannot answer it from the grants alone, because a grant that
    // was refused on load is absent from that list and absent is not the same as never written.
    ping: () => ({
      pong: true,
      at: new Date(now()).toISOString(),
      publicKeyPem: kernel.publicKeyPem,
      restoredGrants: kernel.restoredGrants || null,
      restoredAuthority: kernel.restoredAuthority || null
    }),
    assess: (req) => kernel.assessPlan({
      taskId: req.taskId, steps: req.steps, advisory: req.advisory, provenance: req.provenance
    }),
    authorize: (req) => kernel.authorize({
      taskId: req.taskId, agentId: req.agentId, steps: req.steps, provenance: req.provenance,
      capability: req.capability, advisory: req.advisory, statement: req.statement
    }),
    // The gate's two answers. `statement` is the human's signature; the kernel verifies it and
    // refuses the object literal, so an agent that asks the authority to approve gets nothing
    // without a person.
    approve: (req) => kernel.grantApproval({
      taskId: req.taskId, action: req.action, riskLevel: req.riskLevel, params: req.params,
      statement: req.statement, channel: req.channel, limits: req.limits, reauthenticated: req.reauthenticated
    }),
    reject: (req) => kernel.rejectApproval({
      taskId: req.taskId, action: req.action, reason: req.reason, statement: req.statement, authority: req.authority
    }),
    permit: (req) => kernel.permit({
      capsuleId: req.capsuleId, action: req.action, paramsHash: req.paramsHash, ttlMs: req.ttlMs, taskId: req.taskId
    }),
    append: (req) => {
      const event = req.event || {};
      // An appended event is an event, never a sequence number, a file or a rewrite: the chain is
      // the record, and the only thing a caller may do to it is add to the end.
      if (!event.type) throw new Error('APPEND_NO_TYPE: an appended event needs a type');
      const row = ledger.append({
        type: String(event.type),
        taskId: event.taskId === undefined ? null : event.taskId,
        actor: event.actor ? String(event.actor) : 'agent',
        data: event.data === undefined ? null : event.data
      });
      return { seq: row.seq, hash: row.hash, at: row.at };
    },
    chain: (req) => {
      const from = Number.isInteger(req.from) ? req.from : 0;
      // The verdict travels with the rows. The agent can recompute the hash chain, but only the
      // authority can compare it with the checkpoint on disk and with the head it last saw, and a
      // verdict that dropped those answers would be a weaker one wearing the same name.
      let verdict = null;
      if (typeof ledger.verify === 'function') {
        try { verdict = ledger.verify(); } catch (err) { verdict = null; }
      }
      return { events: ledger.list().slice(from), verdict };
    },
    'clear-state': (req) => kernel.clearState({
      riskLevel: req.riskLevel || null,
      approvalKind: req.approvalKind || null,
      approvedBy: req.approvedBy || null,
      rotate: () => {
        if (typeof options.rotateJournal !== 'function') {
          throw new Error('CLEAR_NO_ROTATION: this authority was not given a way to archive its journal');
        }
        return options.rotateJournal();
      }
    }),
    checkpoint: () => {
      if (typeof ledger.checkpoint !== 'function') {
        throw new Error('CHECKPOINT_UNAVAILABLE: this authority has no checkpoint to write');
      }
      return { checkpoint: ledger.checkpoint() };
    },
    state: (req) => {
      const agentId = String(req.agentId || '');
      if (!agentId) throw new Error('STATE_NO_AGENT: state names an agent');
      return { agentId, state: kernel.agentState(agentId), quarantined: kernel.isAgentQuarantined(agentId) };
    },
    revoked: (req) => ({ revoked: kernel.isRevoked(String(req.capsuleId || '')) }),
    capsule: (req) => ({ capsule: kernel.getCapsule(String(req.capsuleId || '')) }),
    'agent-state': (req) => {
      const agentId = String(req.agentId || '');
      if (!agentId) throw new Error('STATE_NO_AGENT: state names an agent');
      return { agentId, state: kernel.agentState(agentId), quarantined: kernel.isAgentQuarantined(agentId) };
    },
    'recheck-approval': (req) => kernel.recheckApproval(req.ref, req.action, req.params),
    'grant-standing': (req) => kernel.grantStandingGrant(Object.assign({}, req, { authority: undefined })),
    'revoke-standing': (req) => kernel.revokeStandingGrant(Object.assign({}, req, { authority: undefined })),
    'standing-grants': () => ({ grants: kernel.listStandingGrants() }),
    'standing-coverage': (req) => ({ rows: kernel.standingCoverage(req) }),
    'set-agent-state': (req) => kernel.setAgentState(String(req.agentId || ''), String(req.state || ''), {
      by: req.by, reason: req.reason, statement: req.statement
    }),
    // AOCS lives here with the chain it reads and the state it writes. The agent gets its verdicts,
    // not its internals.
    review: (req) => aocs.review({ agentId: req.agentId }),
    scan: () => ({ signals: aocs.scan() }),
    'kill-switch': (req) => aocs.killSwitch(String(req.agentId || ''), req.reason),
    'release-agent': (req) => aocs.release(String(req.agentId || ''), { statement: req.statement, reason: req.reason }),
    attest: (req) => kernel.attest({
      what: req.what, head: req.head, length: req.length, at: req.at, block: req.block
    }),
    revoke: (req) => kernel.revoke(String(req.capsuleId || ''), {
      reason: req.reason, statement: req.statement, taskId: req.taskId
    }),
    approvals: () => ({ approvals: kernel.listApprovals() })
  };

  function handle(message) {
    touchIdle();
    const req = message && typeof message === 'object' ? message : {};
    const id = req.id;
    if (!id || typeof id !== 'string') {
      stats.refused += 1;
      return errorResponse(null, Object.assign(new Error('FRAME_NO_ID: a request carries its id'), { code: 'FRAME_NO_ID' }));
    }
    if (replay.has(id)) {
      stats.replayed += 1;
      return replay.get(id);
    }
    stats.requests += 1;
    const handler = handlers[req.op];
    if (!handler) {
      stats.refused += 1;
      const err = new Error('OP_UNKNOWN: ' + String(req.op) + ' is not an op this authority serves');
      err.code = 'OP_UNKNOWN';
      return remember(id, errorResponse(id, err));
    }
    let response;
    try {
      response = { id, ok: true, result: handler(req) };
    } catch (err) {
      stats.refused += 1;
      response = errorResponse(id, err);
    }
    return remember(id, response);
  }

  let server = null;
  const pidPath = path.join(stateDir, 'horusd.pid');
  // Written before the socket is reachable, so a client that connects can always read the key the
  // authority is about to sign with. A restart with a new key replaces the file, which is the one
  // thing that tells a reader the key changed.
  try {
    const current = fs.existsSync(publicKeyPath) ? fs.readFileSync(publicKeyPath, 'utf8') : null;
    if (current !== kernel.publicKeyPem) fs.writeFileSync(publicKeyPath, kernel.publicKeyPem, { mode: 0o644 });
  } catch (err) { /* the socket still works; a reader that needs the key reports the missing file */ }
  const idleTimeoutMs = Number.isFinite(options.idleTimeoutMs) ? options.idleTimeoutMs : 5 * 60 * 1000;
  let idleTimer = null;

  function pidAlive(pid) {
    if (!Number.isInteger(pid) || pid <= 0) return false;
    try {
      process.kill(pid, 0);
      return true;
    } catch (err) {
      return err && err.code === 'EPERM';
    }
  }

  function clearIdle() {
    if (idleTimer) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
  }

  function touchIdle() {
    if (!idleTimeoutMs || idleTimeoutMs <= 0) return;
    clearIdle();
    idleTimer = setTimeout(() => {
      // Nothing has asked this authority anything for the idle window. It stops itself, and it
      // removes its name before closing the listener, the same way stop() does.
      stop().catch(() => {});
    }, idleTimeoutMs);
    if (typeof idleTimer.unref === 'function') idleTimer.unref();
  }

  // Is something actually listening there? A socket file outlives the process that made it, and a
  // file that is there but refuses a connection is a leftover. The difference matters twice: a
  // second authority must not delete the first one's socket, and a client must not treat a leftover
  // as a live authority.
  function isLive(path) {
    return new Promise((resolve) => {
      let settled = false;
      const socket = net.createConnection(path);
      const finish = (value) => {
        if (settled) return;
        settled = true;
        try { socket.destroy(); } catch (err) { /* already gone */ }
        resolve(value);
      };
      socket.on('connect', () => finish(true));
      // A refusal or a missing path is a definite no. Anything else - a timeout, a connect that never
      // completes because the authority's event loop is busy - means something is there and has not
      // answered yet, and the safe reading of that is "live". The other reading is what produces two
      // authorities: the second start decides the first one is dead, renames its own socket over it,
      // and leaves a running authority on a path nobody can reach.
      socket.on('error', (err) => finish(!(err && (err.code === 'ECONNREFUSED' || err.code === 'ENOENT'))));
      const timer = setTimeout(() => finish(true), 1000);
      if (typeof timer.unref === 'function') timer.unref();
    });
  }

  // A startup lock that is held across an await. The workspace's sync lock primitive cannot be:
  // withExclusive(fn) takes and releases around a synchronous call, so an async fn returns a promise
  // and the lock is already gone. This one is a directory (mkdir is atomic on every filesystem this
  // runs on), created before the bind and removed in a finally after the rename, and it fails closed
  // when it cannot be taken: start() refuses with a name rather than proceeding unlocked.
  const START_LOCK_STALE_MS = 10000;

  async function acquireStartLock(lockPath, deadlineMs) {
    const started = Date.now();
    for (;;) {
      try {
        fs.mkdirSync(lockPath);
        return {
          ok: true,
          release() { try { fs.rmdirSync(lockPath); } catch (err) { /* already gone */ } }
        };
      } catch (err) {
        if (!err || err.code !== 'EEXIST') throw err;
        let age = 0;
        try { age = Date.now() - fs.statSync(lockPath).mtimeMs; } catch (statErr) { age = 0; }
        if (age > START_LOCK_STALE_MS) {
          // A starter that died holding it. Removing the directory is the only way forward, and the
          // age is what makes that safe rather than a guess.
          try { fs.rmdirSync(lockPath); } catch (rmErr) { /* someone else took it */ }
          continue;
        }
        if (Date.now() - started > deadlineMs) return { ok: false, code: 'AUTHORITY_START_BUSY' };
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
    }
  }

  async function start() {
    // No window between "bound" and "visible". The listener binds a path of its own in the same
    // directory and is renamed onto the real one once it is listening; rename is atomic inside one
    // filesystem, so a client that opens the final path opens a socket that is already listening,
    // and a client that opens it before the rename finds nothing rather than a half-open one.
    // One starter at a time, held across the bind and the rename. Without it two daemons can both
    // find no live socket, both bind a private path, and the second rename replaces the first one's
    // socket: the loser then serves a path nobody can reach, which is worse than refusing.
    const lock = await acquireStartLock(socketPath + '.lock', Number(options.startLockWaitMs) || 5000);
    if (!lock.ok) {
      const err = new Error('AUTHORITY_START_BUSY: another authority is starting at ' + socketPath);
      err.code = 'AUTHORITY_START_BUSY';
      throw err;
    }
    try {
      if (fs.existsSync(socketPath) && await isLive(socketPath)) {
        const err = new Error('AUTHORITY_ALREADY_RUNNING: another authority is listening at ' + socketPath);
        err.code = 'AUTHORITY_ALREADY_RUNNING';
        throw err;
      }
      return await bindAndRename();
    } finally {
      lock.release();
    }
  }

  // Bind a private path, then rename it onto the real one. Both happen inside the startup lock.
  async function bindAndRename() {
    const staging = socketPath + '.' + process.pid + '.starting';
    try { fs.unlinkSync(staging); } catch (err) { /* a leftover from a crash, nothing to keep */ }
    return await new Promise((resolve, reject) => {
      server = net.createServer((socket) => {
        socket.setNoDelay(true);
        const reader = protocol.createFrameReader();
        let closed = false;
        const close = () => {
          if (closed) return;
          closed = true;
          try { socket.destroy(); } catch (err) { /* already gone */ }
        };
        socket.on('data', (chunk) => {
          let messages;
          try {
            messages = reader.push(chunk);
          } catch (err) {
            // A frame that cannot be parsed ends the connection: there is no resynchronisation
            // point in a length-prefixed stream, and guessing one would be inventing a boundary.
            close();
            return;
          }
          for (const message of messages) {
            const response = handle(message);
            try { socket.write(protocol.encodeFrame(response)); } catch (err) { close(); return; }
          }
        });
        socket.on('error', () => close());
        socket.on('close', () => { closed = true; });
      });
      server.on('error', (err) => {
        try { fs.unlinkSync(staging); } catch (unlinkErr) { /* nothing to remove */ }
        reject(err);
      });
      server.listen(staging, () => {
        try { fs.chmodSync(staging, 0o600); } catch (err) { /* the socket inherits the umask otherwise */ }
        // A stale file at the real path is not live (checked above); replacing it is the rename.
        try {
          fs.renameSync(staging, socketPath);
        } catch (err) {
          try { fs.unlinkSync(staging); } catch (unlinkErr) { /* nothing to remove */ }
          reject(err);
          return;
        }
        try { fs.chmodSync(socketPath, 0o600); } catch (err) { /* already owner-only */ }
        // The pid file is how the next start knows whether a socket file belongs to a live process.
        // A pid whose process is gone is removed rather than trusted: SIGKILL leaves the file behind
        // and nothing else can clean it up.
        try {
          if (fs.existsSync(pidPath)) {
            const previous = JSON.parse(fs.readFileSync(pidPath, 'utf8'));
            if (previous && previous.pid && !pidAlive(previous.pid)) fs.unlinkSync(pidPath);
          }
        } catch (err) { /* an unreadable pid file is removed below by the write */ }
        try {
          fs.writeFileSync(pidPath, JSON.stringify({
            pid: process.pid, socket: socketPath, startedAt: new Date(now()).toISOString()
          }, null, 2));
        } catch (err) { /* a pid file is a convenience; the socket is the truth */ }
        touchIdle();
        resolve({ ok: true, socketPath, publicKeyPem: kernel.publicKeyPem });
      });
    });
  }

  function stop() {
    return new Promise((resolve) => {
      if (!server) return resolve({ stopped: false });
      // The name goes first, then the listener. Closing the listener while its path is still there
      // leaves a window in which the path exists and refuses connections, which is the same
      // half-open state the rename at start exists to prevent.
      clearIdle();
      try { fs.unlinkSync(socketPath); } catch (err) { /* already gone */ }
      try {
        const recorded = JSON.parse(fs.readFileSync(pidPath, 'utf8'));
        if (recorded && recorded.pid === process.pid) fs.unlinkSync(pidPath);
      } catch (err) { /* no pid file, or not ours to remove */ }
      server.close(() => {
        server = null;
        resolve({ stopped: true });
      });
    });
  }

  return {
    kernel,
    ledger,
    aocs,
    registry,
    socketPath,
    stateDir,
    start,
    stop,
    handle,
    stats,
    replaySize: () => replay.size
  };
}

module.exports = { createAuthorityServer, catalogueRegistry, SOCKET_NAME };
