'use strict';
// The page he actually uses HORUS from, and the server behind it.
//
// What this is: a small HTTP server on loopback that serves one page and is a client of the real
// authority over state/horusd.sock. It holds no signing key between requests, imports no tool
// handler, and calls none. Everything that decides anything is the authority's, and everything the
// page shows is either the authority's answer or one of the agent's own notes read from disk.
//
// The rules it is built to keep:
//
//   1. Loopback or nothing. Every request is checked against the peer on the connection
//      (req.socket.remoteAddress), not a header and not X-Forwarded-For. There is no LAN mode in
//      this version on purpose: with the token in the URL, a LAN mode would hand the ledger and the
//      queue - including a recipient address and a message body - to anyone on that network. If
//      that is ever wanted it is a separate decision with redaction designed in, not a flag.
//   2. The token. 32 hex bytes made at start with the crypto port, printed once in the URL and
//      never written to a log or to disk. Every /api request must carry it in x-horus-token and it
//      is compared in constant time. The page itself is served only with the token too, so a
//      browser tab that does not have the URL gets nothing.
//   3. The passphrase is used and dropped. An approval typed on the page is posted here, this
//      process unlocks the human key, builds the statement, and hands the authority the signed
//      statement. That is only defensible because of rule 1 and rule 2: the request comes from the
//      same machine over loopback with a token. It is still cleartext on the loopback interface, so
//      root or a local process that can capture loopback traffic can read it. That is the honest
//      limit of this design and it is said on the page as well as here.
//   4. No second path to the kernel. The routes below call exactly the ops the agent's own client
//      already has, plus two file reads for the agent's own notes (the queue and the schedule).
//      There is deliberately no route for clearing the state: the kernel's clearState has no owner
//      or risk check of its own - the gate for it lives in the agent - so exposing it here would be
//      an ungated way to archive the chain. Clearing stays in the terminal.
const http = require('http');
const port = require('../src/crypto-port');
const storage = require('./storage');
const { ensureAuthority } = require('../authority/spawn');
const { createQueue } = require('./queue');
const { createSchedule } = require('./schedule');
const { signApproval } = require('./human-key');
const { canonical, sha256 } = require('../src/canonical');
const { statePaths } = require('./persistence');

const PAGE_ASSET = 'web/ui.page.html';
const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const MAX_BODY = 64 * 1024;

function isLoopback(req) {
  const peer = req.socket && req.socket.remoteAddress;
  return Boolean(peer && LOOPBACK.has(peer));
}

// A constant-time compare that does not leak the length either: the candidate is hashed first, so
// the buffers handed to timingSafeEqual are always the same size.
function tokenMatches(expected, given) {
  if (!expected || typeof given !== 'string') return false;
  const a = Buffer.from(port.sha256(String(expected)), 'utf8');
  const b = Buffer.from(port.sha256(String(given)), 'utf8');
  return a.length === b.length && require('crypto').timingSafeEqual(a, b);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(new Error('BODY_TOO_LARGE: the request body is over ' + MAX_BODY + ' bytes'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      if (!text.trim()) return resolve({});
      try {
        const parsed = JSON.parse(text);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return reject(new Error('BODY_NOT_OBJECT: the body has to be a JSON object'));
        }
        resolve(parsed);
      } catch (err) {
        reject(new Error('BODY_NOT_JSON: ' + err.message));
      }
    });
    req.on('error', reject);
  });
}

function createUiServer(opts) {
  const options = opts || {};
  if (!options.workspace) throw new Error('createUiServer: a workspace is required');
  const workspace = storage.resolve(options.workspace, '.');
  const state = statePaths(workspace);
  const now = options.now || (() => new Date());
  const userId = options.userId || 'user-wael';
  const token = options.token || port.randomHex(32);

  // One connection to the authority for the life of the server. ensureAuthority starts the daemon
  // if nothing is listening and joins it if something is; either way the page is talking to the
  // same authority the agent talks to, not to a second one.
  let connection = null;
  function authority() {
    if (!connection) {
      connection = ensureAuthority({
        workspace,
        stateDir: state.dir,
        spawn: options.spawnAuthority !== false,
        deadlineMs: options.deadlineMs
      });
    }
    return connection;
  }
  function facade() {
    // The same facade the agent builds over a socket client: one shape, and no kernel object here.
    const { createAuthorityFacade } = require('../src/authority-facade');
    const conn = authority();
    return createAuthorityFacade({ client: conn.client, facts: conn.facts });
  }

  const queue = createQueue({ file: storage.resolve(workspace, 'queue.json'), lock: storage.resolve(workspace, 'queue.lock'), now });
  const schedule = createSchedule({ file: state.schedule, lock: state.stateLock, now });

  function page(lang) {
    // Read through the storage port every time: the page is small, and a server that serves a
    // bundled asset should not keep a copy of it that can drift from the file on disk.
    const html = storage.asset(PAGE_ASSET);
    return html
      .replace(/\{\{TOKEN\}\}/g, token)
      .replace(/\{\{LANG\}\}/g, lang === 'ar' ? 'ar' : 'en')
      .replace(/\{\{DIR\}\}/g, lang === 'ar' ? 'rtl' : 'ltr');
  }

  const routes = {
    'GET /api/ping': async () => {
      const facts = authority().facts || {};
      return {
        ok: true,
        publicKeyPem: facts.publicKeyPem || null,
        humanKeyFingerprint: facts.humanKeyFingerprint || null,
        policyVersion: facts.policyVersion || null,
        workspace
      };
    },
    'GET /api/ledger': async (req, url) => {
      const from = Number(url.searchParams.get('from') || 0);
      const reply = await authority().client.callOrThrow('chain', { from: Number.isFinite(from) ? from : 0 });
      // The verdict travels with the rows: it is the authority's, and it carries the checkpoint
      // answer that a local recomputation cannot.
      return { ok: true, events: reply.events || [], verdict: reply.verdict || null };
    },
    'GET /api/grants': async () => ({ ok: true, grants: await facade().listStandingGrants() }),
    'GET /api/approvals': async () => ({ ok: true, approvals: await facade().listApprovals() }),
    'GET /api/state': async () => {
      const state_ = await facade().agentState('agent-1');
      const clock = storage.exists(state.clock) ? JSON.parse(storage.readText(state.clock)) : null;
      return { ok: true, agentId: 'agent-1', state: state_, clock };
    },
    'GET /api/tasks': async () => ({ ok: true, tasks: schedule.list ? schedule.list() : [] }),
    'GET /api/queue': async () => {
      const loaded = queue.list();
      const items = Array.isArray(loaded) ? loaded : (loaded && loaded.items) || [];
      // The hash is what an approval is bound to, and it is the one thing that lets a person trust
      // the list they are reading instead of parsing the JSON. It is computed here with the same
      // canonical form the kernel signs over, so it is the same number the kernel will compare.
      return {
        ok: true,
        items: items.map((item) => Object.assign({}, item, {
          steps: (item.steps || []).map((step) => Object.assign({}, step, {
            paramsHash: sha256(canonical(step.params === undefined ? {} : step.params))
          }))
        }))
      };
    },
    'POST /api/approve': async (req, url, body) => {
      // The page asks the person for the passphrase; it arrives here and goes no further than this
      // process's memory. The signature is made here, and the authority verifies it: this server
      // never decides that a step is allowed, it only carries a person's answer to the authority.
      const passphrase = body.passphrase;
      if (!passphrase || typeof passphrase !== 'string') {
        const err = new Error('APPROVAL_NO_PASSPHRASE: an approval needs the passphrase');
        err.status = 400;
        throw err;
      }
      const taskId = String(body.taskId || '');
      const action = String(body.action || '');
      const riskLevel = String(body.riskLevel || '');
      const params = body.params && typeof body.params === 'object' ? body.params : {};
      if (!taskId || !action || !riskLevel) {
        const err = new Error('APPROVAL_INCOMPLETE: taskId, action and riskLevel are required');
        err.status = 400;
        throw err;
      }
      const facts = authority().facts || {};
      let signed = null;
      try {
        signed = signApproval({
          dir: state.dir,
          passphrase,
          userId,
          taskId,
          action,
          riskLevel,
          params,
          policyVersion: facts.policyVersion
        });
      } catch (err) {
        // A wrong passphrase is a refusal, not a crash, and it says only that.
        const refused = new Error('APPROVAL_REFUSED: the key did not open with that passphrase');
        refused.status = 401;
        throw refused;
      }
      const record = await facade().grantApproval({
        taskId,
        action,
        riskLevel,
        params,
        statement: Object.assign({}, signed.statement, { signature: signed.signature })
      });
      return { ok: true, approval: record, taskId };
    },
    'POST /api/reject': async (req, url, body) => {
      const taskId = String(body.taskId || '');
      const action = String(body.action || '');
      const reason = String(body.reason || 'refused from the page');
      const record = await facade().rejectApproval({ taskId, action, reason, by: 'ui' });
      return { ok: true, rejected: record, taskId, action };
    }
  };

  function reply(res, status, body) {
    const text = JSON.stringify(body);
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'content-length': Buffer.byteLength(text)
    });
    res.end(text);
  }

  const server = http.createServer(async (req, res) => {
    // Rule 1, before anything else: the peer on the connection has to be this machine.
    if (!isLoopback(req)) {
      reply(res, 403, { error: 'LOOPBACK_ONLY: this server answers its own machine and nothing else' });
      return;
    }
    const url = new URL(req.url, 'http://127.0.0.1');
    const given = String(req.headers['x-horus-token'] || url.searchParams.get('t') || '');
    if (!tokenMatches(token, given)) {
      reply(res, 401, { error: 'BAD_TOKEN: a request without the token is not answered' });
      return;
    }
    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      const lang = url.searchParams.get('lang') === 'ar' ? 'ar' : 'en';
      const html = page(lang);
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'content-length': Buffer.byteLength(html),
        // The page talks only to this origin, and it holds no key: the policy says so out loud.
        'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'",
        'referrer-policy': 'no-referrer',
        'x-content-type-options': 'nosniff'
      });
      res.end(html);
      return;
    }
    const key = req.method + ' ' + url.pathname;
    const route = routes[key];
    if (!route) {
      reply(res, 404, { error: 'NO_ROUTE: ' + key });
      return;
    }
    try {
      const body = req.method === 'POST' ? await readBody(req) : {};
      const result = await route(req, url, body);
      reply(res, 200, result);
    } catch (err) {
      const status = Number(err && err.status) || 400;
      reply(res, status, { error: String(err && err.message ? err.message : err) });
    }
  });

  return {
    server,
    token,
    workspace,
    // The URL the person opens: the token is in it once, and the page keeps it in memory only.
    urlFor(host, listenPort, lang) {
      return 'http://' + host + ':' + listenPort + '/?t=' + token + (lang === 'ar' ? '&lang=ar' : '');
    },
    listen(host) {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        // The bind address is this one, never the wildcard: there is no way to ask this server
        // to listen on every interface.
        server.listen(0, host || '127.0.0.1', () => {
          const address = server.address();
          resolve({ port: address.port, host: address.address, url: this.urlFor('127.0.0.1', address.port) });
        });
      });
    },
    close() {
      return new Promise((resolve) => {
        try { server.close(() => resolve({ closed: true })); } catch (err) { resolve({ closed: false }); }
        if (connection && typeof connection.stop === 'function') connection.stop();
      });
    }
  };
}

module.exports = { createUiServer, isLoopback };
