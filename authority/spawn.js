'use strict';
// Starting the authority, from the agent side.
//
// The agent process does not hold a key, so it cannot decide anything. What it can do is make sure
// the authority is running: if the socket is there, use it; if it is not, start bin/horusd, wait for
// the line that says it is listening, and use that. The child is this command's child - it is
// stopped when the command exits - so a short-lived CLI run does not leave a daemon behind, and a
// daemon the user started themselves is left alone.
//
// The wait is synchronous on purpose. createAgent is synchronous and every caller expects it to be,
// so this polls for the socket with the same sleep primitive the lock code uses rather than turning
// the whole construction path async.
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const storage = require('../agent/storage');
const { createAuthorityClient } = require('./client');
const { DEFAULT_CONSTITUTION } = require('../src/policy');

const WAIT_MS = 10000;

function waitForSocket(socketPath, deadlineMs) {
  const started = Date.now();
  while (Date.now() - started < deadlineMs) {
    if (fs.existsSync(socketPath)) return true;
    storage.sleepSync(20);
  }
  return fs.existsSync(socketPath);
}

// One connection per socket path in this process. A second agent in the same process asking for the
// same workspace does not start a second daemon: it uses the one already running, which is both
// faster and the only way two agents here can be sure they are asking the same authority.
const SHARED = new Map();

// opts: {workspace, state, socketPath, spawn: false to refuse to start one, env}
// Returns {client, facts, socketPath, started, stop()}.
function ensureAuthority(opts) {
  const options = opts || {};
  const workspace = storage.resolve(options.workspace || '.horus-workspace', '.');
  const stateDir = options.stateDir || storage.resolve(workspace, 'state');
  const socketPath = options.socketPath || storage.resolve(stateDir, 'horusd.sock');

  // The authority verifies statements against the workspace's enrolled human key, so a key the
  // caller holds in memory has to be on disk where the daemon can read it. The public half is not a
  // secret; the private half never leaves the process that signs.
  if (options.humanPublicKeyPem) {
    const humanPublicPath = storage.resolve(stateDir, 'human-public.pem');
    storage.mkdirp(stateDir);
    if (!storage.exists(humanPublicPath) || storage.readText(humanPublicPath) !== String(options.humanPublicKeyPem)) {
      storage.writeText(humanPublicPath, String(options.humanPublicKeyPem));
    }
  }

  const shared = SHARED.get(socketPath);
  if (shared && fs.existsSync(socketPath)) {
    return { client: shared.client, facts: shared.facts, socketPath, started: false, stop: () => {}, child: null };
  }
  // A socket file with a pid file whose process is gone, or a live pid with a socket nobody answers
  // on, is stale. It is removed before anything else so the start below is not fighting a corpse.
  const pidPath = storage.resolve(stateDir, 'horusd.pid');
  function pidAlive(pid) {
    if (!Number.isInteger(pid) || pid <= 0) return false;
    try { process.kill(pid, 0); return true; } catch (err) { return err && err.code === 'EPERM'; }
  }
  if (fs.existsSync(pidPath)) {
    let recorded = null;
    try { recorded = JSON.parse(fs.readFileSync(pidPath, 'utf8')); } catch (err) { recorded = null; }
    const alive = recorded && pidAlive(recorded.pid);
    if (!alive || !fs.existsSync(socketPath)) {
      // Dead process, or a live pid with no socket: either way nothing is serving this path, and the
      // pid file is only a hint. The socket file is NOT removed here. Two processes starting at once
      // both read this pid file, and one of them reading it a moment before the winner rewrites it
      // would delete a socket that is already serving - which leaves a live authority nobody can
      // reach, the worst of the three outcomes. The daemon binds a private path and renames it onto
      // this one, so a leftover file is replaced atomically and never has to be cleared first.
      try { fs.unlinkSync(pidPath); } catch (err) { /* already gone */ }
    }
  }
  let child = null;
  let started = false;
  if (!fs.existsSync(socketPath)) {
    if (options.spawn === false) {
      const err = new Error('AUTHORITY_UNAVAILABLE: no authority is listening at ' + socketPath + ' and this call may not start one');
      err.code = 'AUTHORITY_UNAVAILABLE';
      throw err;
    }
    const daemon = path.join(__dirname, '..', 'bin', 'horusd');
    // No pipes: a pipe the parent holds open is a handle that keeps the command alive after its
    // work is done, and this child is meant to be invisible. Readiness is the socket file, not a
    // line on stdout, which is also what a daemon the user started themselves gives us.
    child = spawn(process.execPath, [daemon, '--workspace', workspace, '--state', stateDir, '--socket', socketPath,
      '--user', String(options.userId || 'user-wael')], {
      stdio: 'ignore',
      env: Object.assign({}, process.env, options.env || {})
    });
    child.unref();
    started = true;
    const ready = waitForSocket(socketPath, Number(options.waitMs) || WAIT_MS);
    if (!ready) {
      const err = new Error('AUTHORITY_UNAVAILABLE: the authority did not come up at ' + socketPath + ' (start it yourself with: node bin/horusd --workspace ' + workspace + ')');
      err.code = 'AUTHORITY_UNAVAILABLE';
      throw err;
    }
  }

  const client = createAuthorityClient({ socketPath, deadlineMs: options.deadlineMs });
  // The facts a call site needs to build a statement. The policy version is the constitution's, and
  // the authority judges under the same one; the human fingerprint is read from the workspace's
  // public key file, which is not a secret.
  const humanPublicPath = storage.resolve(stateDir, 'human-public.pem');
  const humanPublicKeyPem = fs.existsSync(humanPublicPath) ? fs.readFileSync(humanPublicPath, 'utf8') : null;
  const publicKeyPath = storage.resolve(stateDir, 'kernel-public.pem');
  const publicKeyPem = fs.existsSync(publicKeyPath) ? fs.readFileSync(publicKeyPath, 'utf8') : null;
  const facts = {
    publicKeyPem,
    policyVersion: DEFAULT_CONSTITUTION.version,
    humanKeyFingerprint: humanPublicKeyPem ? require('../src/crypto-port').sha256(humanPublicKeyPem).slice(0, 32) : null,
    now: options.now || (() => new Date())
  };

  let stopped = false;
  function stop() {
    if (stopped) return;
    stopped = true;
    if (child) {
      try { child.kill('SIGTERM'); } catch (err) { /* already gone */ }
    }
  }
  if (child) process.on('exit', stop);

  SHARED.set(socketPath, { client, facts });
  return { client, facts, socketPath, started, stop, child };
}

module.exports = { ensureAuthority };
