'use strict';
// The four tools the agent is allowed to use, each registered with its risk level.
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

function buildTools(opts) {
  const options = opts || {};
  const search = options.search;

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
      action: 'email.send',
      riskLevel: 'R3',
      description: 'send an email as the user',
      params: {
        to: { type: 'string', required: true, maxLength: 200 },
        subject: { type: 'string', required: true, maxLength: 200 },
        body: { type: 'string', required: true, maxLength: 20000 }
      },
      handler: (p) => {
        // No SMTP, no network: v0.2 writes a real RFC 5322 message to the outbox so the step is
        // observable and testable, and says so. Sending for real needs a relay this version does
        // not ship, and the README says that instead of pretending otherwise.
        const dir = storage.resolve(options.workspace, 'outbox');
        storage.mkdirp(dir);
        const messageId = 'msg-' + port.randomHex(6);
        const eml = [
          'From: the user (via HORUS)',
          'To: ' + p.to,
          'Subject: ' + p.subject,
          'Message-ID: <' + messageId + '@horus.local>',
          'Date: ' + new Date().toUTCString(),
          'MIME-Version: 1.0',
          'Content-Type: text/plain; charset=utf-8',
          '',
          p.body
        ].join('\r\n');
        storage.writeText(storage.resolve(dir, messageId + '.eml'), eml);
        return {
          ok: true,
          data: {
            messageId,
            to: p.to,
            subject: p.subject,
            bytes: byteLength(p.body),
            transport: 'file',
            path: 'outbox/' + messageId + '.eml'
          }
        };
      },
      verify: (result) => {
        const id = result && result.data && result.data.messageId;
        if (!id) return { passed: false, detail: 'no message id in the result' };
        const abs = storage.resolve(options.workspace, 'outbox/' + id + '.eml');
        const here = storage.exists(abs);
        return { passed: here, detail: here ? 'the message is on disk in the outbox' : 'the message is not on disk' };
      }
    }
  ];
}

function createAgentTools(opts) {
  const options = opts || {};
  if (!options.workspace) throw new Error('createAgentTools: workspace required');
  if (!options.search) throw new Error('createAgentTools: a search transport required');
  const workspace = storage.resolve(options.workspace, '.');
  storage.mkdirp(storage.resolve(workspace, RUN_SPACE));
  const registry = createToolRegistry();
  const definitions = buildTools(Object.assign({}, options, { workspace }));
  for (const def of definitions) registry.register(def);
  for (const extra of options.extraTools || []) registry.register(extra);
  return { registry, workspace, resolveInside: (rel, o) => resolveInside(workspace, rel, o) };
}

module.exports = { createAgentTools, buildTools, resolveInside, RUN_SPACE };
