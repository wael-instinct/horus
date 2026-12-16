'use strict';
// One authority for a workspace, for the tests that need two or more processes to reach it.
//
// The seam moved the kernel into its own process. A test that proves a property about two processes
// therefore needs a process both of them talk to, and it has to be started by the test: the agent
// starts a daemon as its own child, which is right for one command and useless for a race, because
// the first child to exit takes the authority with it.
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const { TEST_HUMAN } = require('./human');

const ROOT = path.join(__dirname, '..');
const HORUSD = path.join(ROOT, 'bin', 'horusd');

async function startAuthority(workspace) {
  const stateDir = path.join(workspace, 'state');
  fs.mkdirSync(stateDir, { recursive: true });
  // The authority verifies a human statement against the workspace's enrolled key, and it reads
  // that key once, at start. Writing it here means a grant signed by the test's human verifies.
  fs.writeFileSync(path.join(stateDir, 'human-public.pem'), TEST_HUMAN.publicKeyPem);
  const socketPath = path.join(stateDir, 'horusd.sock');
  // A daemon that is already listening is the authority for this workspace, whoever started it: the
  // test process's own agent starts one as its child. Starting a second is refused by the lock, and
  // reusing this one is also what the design says - one authority per workspace.
  if (fs.existsSync(socketPath)) {
    const live = await answering(socketPath);
    if (live) {
      const publicPath = path.join(stateDir, 'kernel-public.pem');
      return {
        socketPath,
        pid: null,
        adopted: true,
        publicKeyPem: fs.existsSync(publicPath) ? fs.readFileSync(publicPath, 'utf8') : null,
        output: () => '',
        stop: async () => ({ stopped: false })
      };
    }
  }
  const child = spawn(process.execPath, [HORUSD, '--workspace', workspace], { cwd: ROOT });
  child.stdout.setEncoding('utf8');
  child.stderr.setEncoding('utf8');
  let out = '';
  let err = '';
  child.stderr.on('data', (chunk) => { err += chunk; });
  return new Promise((resolve, reject) => {
    let settled = false;
    child.stdout.on('data', (chunk) => {
      out += chunk;
      if (settled || out.indexOf('listening') < 0) return;
      settled = true;
      // The pipe goes quiet once the authority is listening, and a pipe that stays open keeps the
      // test process alive after the last test. The child itself is unref'd for the same reason:
      // it is stopped by stop(), not by node waiting for it.
      try { child.stdout.removeAllListeners('data'); child.stdout.destroy(); } catch (err) { /* already gone */ }
      try { child.stderr.destroy(); } catch (err) { /* already gone */ }
      try { child.unref(); } catch (err) { /* nothing to unref */ }
      const publicPath = path.join(stateDir, 'kernel-public.pem');
      resolve({
        socketPath,
        pid: child.pid,
        publicKeyPem: fs.existsSync(publicPath) ? fs.readFileSync(publicPath, 'utf8') : null,
        output: () => out,
        stop: () => new Promise((done) => {
          if (child.exitCode !== null) return done();
          child.once('exit', () => done());
          child.kill('SIGTERM');
        })
      });
    });
    child.once('exit', (code) => {
      if (settled) return;
      settled = true;
      reject(new Error('horusd exited with ' + code + ' before it listened: ' + err));
    });
  });
}

// One authority per workspace for the length of this process: a test that starts five children
// wants them all talking to the same one, and a test that starts two wants the same. Stopped when
// the process exits, so a run does not leave daemons behind.
const RUNNING = new Map();
function ensureAuthority(workspace) {
  const key = path.resolve(workspace);
  if (!RUNNING.has(key)) RUNNING.set(key, startAuthority(key));
  return RUNNING.get(key);
}

function stopAll() {
  const stops = [];
  for (const pending of RUNNING.values()) stops.push(pending.then((rig) => rig.stop()).catch(() => {}));
  RUNNING.clear();
  return Promise.all(stops);
}

process.on('exit', () => {
  for (const rig of RUNNING.values()) { rig.then((r) => r.stop()).catch(() => {}); }
});

// Does something actually answer on this socket? A file is not an authority: a killed daemon
// leaves one behind.
function answering(socketPath) {
  const { createAuthorityClient } = require('../authority/client');
  const client = createAuthorityClient({ socketPath, deadlineMs: 2000 });
  return client.callOrThrow('ping', {}).then(() => true).catch(() => false);
}

module.exports = { startAuthority, ensureAuthority, stopAll };
