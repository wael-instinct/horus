'use strict';
// The four tools the agent is allowed to use, each registered with its risk level. Two of them
// reach the world: web.search reads the live web, email.send hands a message to a real SMTP server.
// Both keep their risk level and go through the same gate.
//
// This file is the extension point. To add a fifth tool:
//   1. write a definition { action, riskLevel, description, params, handler, verify? } and add it
//      to buildTools below, or pass it in `extraTools` when you build the agent;
//   2. give it a risk level from the one table (R0..R4) - the gate, the verifier and the approval
//      prompt all follow from that level, and nothing here can lower it;
//   3. add a plan rule for it in agent/planner.js (the model planner picks it up automatically,
//      because its prompt is built from registry.list());
//   4. add a test that it stops at the level its table row says it should.
//
// The agent never calls a handler. Only the Execution Gateway calls registry.execute, and only
// with the ticket it mints after all six checks pass. A structural test pins that.
const storage = require('./storage');
const { createToolRegistry } = require('../src/registry');
const { composeMessage } = require('./mailer');
const { canonical, sha256: hashOf } = require('../src/canonical');
const port = require('../src/crypto-port');

const RUN_SPACE = 'runs';

function sha256(text) {
  return port.sha256(text);
}

// TextEncoder is in Node 18 and in every browser, so this stays runtime-agnostic (Buffer is not).
function byteLength(text) {
  return new TextEncoder().encode(String(text)).length;
}

// Every path a tool touches is resolved here first, and has to land inside the workspace.
// A write additionally has to land inside runs/, which is the task space the risk table means
// when it says R1 is "a low-impact write inside the task space".
function resolveInside(root, relative, opts) {
  const options = opts || {};
  if (typeof relative !== 'string' || !relative) throw new Error('PATH_INVALID: a path is required');
  if (storage.isAbsolute(relative)) throw new Error('PATH_INVALID: paths are relative to the workspace, not absolute');
  const abs = storage.resolve(root, relative);
  const rootWithSep = root.endsWith(storage.sep) ? root : root + storage.sep;
  if (abs !== root && !abs.startsWith(rootWithSep)) throw new Error('PATH_OUTSIDE_WORKSPACE: ' + relative);
  if (options.under) {
    const underAbs = storage.resolve(root, options.under);
    const underWithSep = underAbs + storage.sep;
    if (!abs.startsWith(underWithSep)) {
      throw new Error('PATH_OUTSIDE_TASK_SPACE: ' + relative + ' is not inside ' + options.under + '/');
    }
  }
  return abs;
}

// The workspace holds the kernel's private key and the approval and grant files under state/. The
// read tool resolves any path inside the workspace, so it would serve them: an R0 read of
// state/kernel-key.pem is a read of the key that signs every capsule. The guard belongs here, at
// the tool, because the tool is what turns a path into bytes.
const STATE_DIR = 'state';

// The lexical guard above compares the path as written. That is not enough on a real filesystem:
// a symlink inside the workspace that points at state/ is spelled "link/kernel-key.pem" and reads
// the key. So the same comparison is made again on the resolved paths: the candidate through
// realpath, and each state root through realpath. A path that does not resolve at all is either
// missing or a link whose target is missing, and a dangling link is refused rather than treated as
// an absent file.
function realOf(target) {
  try { return storage.realpath(target); } catch (err) { return null; }
}

function linkAt(target) {
  try { return storage.lstat(target).isSymbolicLink === true; } catch (err) { return false; }
}

function insideDir(child, parent) {
  if (!child || !parent) return false;
  const withSep = parent.endsWith(storage.sep) ? parent : parent + storage.sep;
  return child === parent || child.startsWith(withSep);
}

// null when the path is acceptable, or the reason it is not.
function realStateRefusal(abs, workspace, stateDir) {
  const real = realOf(abs);
  if (!real) {
    if (linkAt(abs)) return 'SYMLINK_DANGLING: ' + abs + ' is a link whose target is not there';
    return null;
  }
  const roots = [storage.resolve(workspace, STATE_DIR)];
  if (stateDir) roots.push(storage.resolve(stateDir, '.'));
  for (const root of roots) {
    const realRoot = realOf(root);
    if (realRoot && insideDir(real, realRoot)) {
      return 'STATE_DIR_REFUSED: ' + abs + ' resolves to ' + real + ', inside ' + realRoot +
        ', which holds the signing key and the approval and grant records. The tool does not serve that directory.';
    }
  }
  const realWorkspace = realOf(storage.resolve(workspace, '.'));
  if (realWorkspace && !insideDir(real, realWorkspace)) {
    return 'PATH_OUTSIDE_WORKSPACE: ' + abs + ' resolves to ' + real + ', outside the workspace';
  }
  return null;
}

function shownRel(workspace, abs) {
  const rel = storage.relative(storage.resolve(workspace, '.'), abs);
  return rel && !rel.startsWith('..') ? rel : abs;
}

function stateRefusal(abs, workspace, stateDir) {
  const roots = [];
  if (stateDir) roots.push(storage.resolve(stateDir, '.'));
  roots.push(storage.resolve(workspace, STATE_DIR));
  for (const root of roots) {
    const withSep = root.endsWith(storage.sep) ? root : root + storage.sep;
    if (abs === root || abs.startsWith(withSep)) return root;
  }
  return null;
}

function buildTools(opts) {
  const options = opts || {};
  const search = options.search;
  const mailer = options.mailer;

  return [
    {
      action: 'web.search',
      riskLevel: 'R0',
      description: 'search the web',
      params: { query: { type: 'string', required: true, maxLength: 300 } },
      handler: async (p) => {
        const found = await search.search(p.query);
        return { ok: true, data: { query: p.query, engine: found.engine, results: found.results } };
      }
    },
    {
      action: 'files.read',
      riskLevel: 'R0',
      description: 'read a file inside the workspace',
      params: { path: { type: 'string', required: true, maxLength: 300 } },
      handler: (p) => {
        const abs = resolveInside(options.workspace, p.path);
        const stateRoot = stateRefusal(abs, options.workspace, options.stateDir);
        if (stateRoot) {
          throw new Error('STATE_DIR_REFUSED: ' + p.path + ' is inside ' + shownRel(options.workspace, stateRoot) +
            '/, which holds the signing key and the approval and grant records. The read tool does not serve that directory.');
        }
        const realRefusal = realStateRefusal(abs, options.workspace, options.stateDir);
        if (realRefusal) throw new Error(realRefusal);
        if (!storage.exists(abs)) throw new Error('FILE_NOT_FOUND: ' + p.path);
        const text = storage.readText(abs);
        return { ok: true, data: { path: p.path, bytes: byteLength(text), text: text.slice(0, 4000) } };
      }
    },
    {
      action: 'files.write',
      riskLevel: 'R1',
      description: 'write a file inside the task space',
      params: {
        path: { type: 'string', required: true, maxLength: 300 },
        content: { type: 'string', required: true, maxLength: 20000 }
      },
      handler: (p) => {
        const abs = resolveInside(options.workspace, p.path, { under: RUN_SPACE });
        // A write through a link would land wherever the link points, which is how a task space
        // write reaches the key directory.
        const realRefusal = realStateRefusal(abs, options.workspace, options.stateDir);
        if (realRefusal) throw new Error(realRefusal);
        storage.writeText(abs, p.content);
        return {
          ok: true,
          data: { path: p.path, bytes: byteLength(p.content), sha256: sha256(p.content) }
        };
      },
      // V2 data validity: read the file back from disk and compare it with what we meant to write.
      verify: (result) => {
        const rel = result && result.data && result.data.path;
        if (!rel) return { passed: false, detail: 'no path in the result' };
        const abs = resolveInside(options.workspace, rel, { under: RUN_SPACE });
        if (!storage.exists(abs)) return { passed: false, detail: 'the file is not on disk after the write' };
        const back = storage.readText(abs);
        const same = sha256(back) === result.data.sha256;
        return { passed: same, detail: same ? 'read back from disk: same bytes' : 'the file on disk differs from what was written' };
      }
    },
    {
      // Not a task tool. The row exists so the risk table has a level for the operation: clearing
      // the state is R3, and agent.clearState() asks the table for that level, checks the caller is
      // the owner, and asks for approval before it archives anything. A handler that refuses keeps
      // the operation out of the gateway, because a tool runs inside a task and this does not.
      action: 'state.clear',
      riskLevel: 'R3',
      description: 'archive the ledger and start a new chain (owner action, not a task step)',
      params: {},
      handler: () => {
        throw new Error('STATE_CLEAR_NOT_A_TOOL: use agent.clearState(), which checks the owner and asks first');
      }
    },
    {
      // Not a task tool either. A price change is R3 and lives in agent/pricing.js, which asks the
      // owner and asks the table for this level; the row exists so the table has one to give.
      action: 'pricing.change',
      riskLevel: 'R3',
      description: 'change a configured price (owner action, not a task step)',
      params: {},
      handler: () => {
        throw new Error('PRICING_CHANGE_NOT_A_TOOL: use agent pricing, which checks the owner and asks first');
      }
    },
    {
      action: 'email.send',
      riskLevel: 'R3',
      description: 'send an email as the user',
      params: {
        to: { type: 'string', required: true, maxLength: 200 },
        subject: { type: 'string', required: true, maxLength: 200 },
        body: { type: 'string', required: true, maxLength: 20000 }
      },
      handler: async (p) => {
        // Two transports behind one tool, and the result says which one ran. With SMTP configured
        // the message really leaves, and the server's own acceptance line comes back with it. With
        // no server the message is written to outbox/ and the result says sent:false, because a
        // file in a folder is not a delivery and must never be reported as one.
        const messageId = 'msg-' + port.randomHex(8);
        const bytes = byteLength(p.body);
        // The same fingerprint the approval prompt shows: a relay can recompute it and refuse a
        // message that is not the one the caller says was approved.
        const paramsHash = hashOf(canonical({ to: p.to, subject: p.subject, body: p.body }));
        if (mailer.configured()) {
          const sent = await mailer.send({ to: p.to, subject: p.subject, body: p.body, messageId, paramsHash });
          const dir = storage.resolve(options.workspace, 'outbox/sent');
          storage.mkdirp(dir);
          storage.writeText(storage.resolve(dir, messageId + '.eml'), sent.raw);
          return {
            ok: true,
            data: {
              sent: true,
              transport: sent.transport || 'smtp',
              server: sent.server,
              paramsHash,
              messageId,
              to: p.to,
              subject: p.subject,
              bytes,
              accepted: sent.accepted,
              response: sent.response,
              transcript: sent.transcript,
              path: 'outbox/sent/' + messageId + '.eml'
            }
          };
        }
        const composed = composeMessage({
          from: mailer.from || 'horus@localhost',
          fromName: mailer.fromName || undefined,
          to: p.to,
          subject: p.subject,
          body: p.body,
          messageId
        });
        const dir = storage.resolve(options.workspace, 'outbox');
        storage.mkdirp(dir);
        storage.writeText(storage.resolve(dir, messageId + '.eml'), composed.raw);
        return {
          ok: true,
          data: {
            sent: false,
            // A result that only wrote a file is simulated, and it says so. The gateway caps its
            // verification level at V2 and the report says plainly that nothing was delivered.
            simulated: true,
            transport: 'file',
            messageId,
            to: p.to,
            subject: p.subject,
            bytes,
            path: 'outbox/' + messageId + '.eml',
            note: 'no SMTP server is configured, so this message was written to the outbox and not sent'
          }
        };
      },
      // V2 data validity: the message has to be on disk, and a claimed delivery has to carry the
      // server's acceptance line. A transport that reported nothing accepted fails here.
      verify: (result) => {
        const data = (result && result.data) || null;
        if (!data || !data.messageId) return { passed: false, detail: 'no message id in the result' };
        if (!data.path) return { passed: false, detail: 'the result does not say where the message went' };
        const abs = storage.resolve(options.workspace, data.path);
        if (!storage.exists(abs)) return { passed: false, detail: 'no copy of the message is on disk' };
        if (data.transport === 'smtp' || data.transport === 'relay') {
          const accepted = data.sent === true && /^2\d\d/.test(String(data.response || ''));
          return {
            passed: accepted,
            detail: accepted
              ? 'the server accepted the message: ' + String(data.response).slice(0, 90)
              : 'the transport did not report an accepted message'
          };
        }
        return { passed: data.sent === false, detail: 'no server configured: the message is on disk in the outbox and was not sent' };
      }
    }
  ];
}

function createAgentTools(opts) {
  const options = opts || {};
  if (!options.workspace) throw new Error('createAgentTools: workspace required');
  if (!options.search) throw new Error('createAgentTools: a search transport required');
  if (!options.mailer) throw new Error('createAgentTools: a mail transport required');
  const workspace = storage.resolve(options.workspace, '.');
  storage.mkdirp(storage.resolve(workspace, RUN_SPACE));
  const registry = createToolRegistry();
  const definitions = buildTools(Object.assign({}, options, { workspace }));
  for (const def of definitions) registry.register(def);
  for (const extra of options.extraTools || []) registry.register(extra);
  // The list is closed here: after this point nothing may add a tool, because the risk level of a
  // tool is what policy reads, and a caller that can add one can choose its own.
  if (typeof registry.seal === 'function') registry.seal();
  return { registry, workspace, resolveInside: (rel, o) => resolveInside(workspace, rel, o) };
}

module.exports = { createAgentTools, buildTools, resolveInside, RUN_SPACE };
