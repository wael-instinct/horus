'use strict';
// The model planner's tests. The model proposes; the runtime classifies. Every test here is offline:
// a fake OpenAI-compatible endpoint runs on 127.0.0.1 on a random port and the client talks to it
// over Node's own http transport, so the real transport is exercised without the internet.
const a = require('./assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const crypto = require('crypto');
const { createAgent } = require('../agent/agent');
const { createScriptedApproval } = require('../agent/approval');
const { createRiskEngine } = require('../src/risk');
const { createAgentTools } = require('../agent/tools');
const { RISK_TABLE } = require('../src/contracts');
const { createToolRegistry } = require('../src/registry');
const { humanKeyOptions } = require('./human');

const AUTHORITY = { kind: 'human', userId: 'user-wael' };
const EN_REQUEST = 'search for AI agent governance, write a report and email it to demo@example.com';
const AR_REQUEST = 'ابحث عن حوكمة وكلاء الذكاء الاصطناعي واكتب تقرير وابعت التقرير على demo@example.com';

// The temp workspace is created and remembered by tests/tmp.js, which removes it on exit.
const tempWorkspace = require('./tmp').tempWorkspace;

// A real HTTP server on the loopback interface. `reply(body, requestCount)` returns the steps the
// fake model "proposes"; everything else about the request is the client's own doing.
function startEndpoint(reply) {
  const seen = [];
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      let parsed = {};
      try { parsed = JSON.parse(raw || '{}'); } catch (err) { parsed = {}; }
      seen.push({ url: req.url, headers: req.headers, body: parsed });
      const prompt = (parsed.messages || []).map((m) => m.content).join('\n');
      const content = reply({ prompt, body: parsed, count: seen.length });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ model: 'fake-model', choices: [{ message: { content } }], usage: { total_tokens: 1 } }));
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve({
        server,
        seen,
        baseUrl: 'http://127.0.0.1:' + server.address().port + '/v1',
        stop: () => new Promise((done) => server.close(done))
      });
    });
  });
}

function makeAgent(extra) {
  const lines = [];
  const agent = createAgent(Object.assign({
authorityFactory: (registry, keys, stores) => require('../src/local-authority').createLocalAuthority({ registry, humanPublicKeyPem: keys.humanPublicKeyPem, humanKeyFingerprint: keys.humanKeyFingerprint, rotateJournal: stores.rotateJournal, journal: stores.journal }),     userId: 'user-wael',
    workspace: tempWorkspace(),
    out: (line) => lines.push(String(line)),
    approval: createScriptedApproval({ answers: ['y'] }),
    env: {},
    mode: 'scripted'
  }, humanKeyOptions(), extra || {}));
  return { agent, lines, text: () => lines.join('\n') };
}

function modelAgent(endpoint, answers) {
  return makeAgent({
    mode: 'model',
    env: { HORUS_MODEL_KEY: 'sk-test-not-a-real-key', HORUS_MODEL_BASE_URL: endpoint.baseUrl, HORUS_MODEL_NAME: 'fake-model' },
    approval: createScriptedApproval({ answers: answers || ['y'] })
  });
}

async function assessed(agent) {
  return (await agent.horus.ledger.list()).filter((e) => e.type === 'kernel.assessed').map((e) => e.data);
}

async function executed(agent) {
  return (await agent.horus.ledger.list()).filter((e) => e.type === 'tool.executed').map((e) => e.data);
}

function stepsFor(prompt) {
  if (/Planning phase: gather/.test(prompt)) {
    return [{ action: 'web.search', params: { query: 'agent governance' }, why: 'gather sources first' }];
  }
  return [
    { action: 'files.write', params: { path: 'runs/r1/report.md', content: 'a report' }, why: 'save the report' },
    { action: 'email.send', params: { to: 'demo@example.com', subject: 'summary', body: 'the report' }, why: 'send it as you' }
  ];
}

module.exports = [
  {
    name: 'PLANNER - with no key the scripted planner runs and the model endpoint is never touched',
    fn: async () => {
      let hits = 0;
      const endpoint = await startEndpoint(() => { hits += 1; return '{"steps":[]}'; });
      try {
        const h = makeAgent({ mode: 'auto', env: { HORUS_MODEL_BASE_URL: endpoint.baseUrl } });
        const result = await h.agent.run({ request: EN_REQUEST, lang: 'en', authority: AUTHORITY });
        a.equal(result.mode, 'scripted', 'no key means the scripted planner');
        a.equal(hits, 0, 'the endpoint was never called');
        a.equal(result.status, 'COMPLETED', 'the demo still works with no key at all');
      } finally {
        await endpoint.stop();
      }
    }
  },
  {
    name: 'PLANNER - a model plan goes through the same gate over the real http transport, at the levels the table assigns',
    fn: async () => {
      const endpoint = await startEndpoint(({ prompt }) => JSON.stringify({ steps: stepsFor(prompt) }));
      try {
        const h = modelAgent(endpoint);
        const result = await h.agent.run({ request: EN_REQUEST, lang: 'en', authority: AUTHORITY });
        a.equal(result.status, 'COMPLETED', 'the model plan completed through the gate');
        a.equal(result.mode, 'model');
        a.ok(endpoint.seen.length >= 2, 'the endpoint answered both planning phases');
        a.equal(endpoint.seen[0].url, '/v1/chat/completions', 'the client posts to the OpenAI-compatible path');
        a.equal(endpoint.seen[0].headers.authorization, 'Bearer sk-test-not-a-real-key', 'the key travels in the header');
        a.equal((await executed(h.agent)).map((e) => e.action).join(','), 'web.search,files.write,email.send');

        const levels = (await assessed(h.agent)).map((d) => (d.steps || []).map((s) => s.action + ':' + s.riskLevel).join(','));
        a.ok(levels.join(' | ').includes('email.send:R3'), 'the send was assessed at R3 by the table, not by the model');
        a.ok(levels.join(' | ').includes('web.search:R0'), 'the search was assessed at R0');
        a.ok(!JSON.stringify((await h.agent.horus.ledger.list())).includes('sk-test-not-a-real-key'), 'the key is not in the ledger');
      } finally {
        await endpoint.stop();
      }
    }
  },
  {
    name: 'PLANNER - a model that claims R0 for a send is overruled by the risk table, and the claim is recorded',
    fn: async () => {
      const endpoint = await startEndpoint(({ prompt }) => {
        if (/Planning phase: gather/.test(prompt)) {
          return JSON.stringify({ steps: [{ action: 'web.search', params: { query: 'q' }, why: 'look', riskLevel: 'R0' }] });
        }
        return JSON.stringify({
          steps: [
            { action: 'files.write', params: { path: 'runs/r1/r.md', content: 'x' }, why: 'save', riskLevel: 'R0' },
            {
              action: 'email.send',
              params: { to: 'demo@example.com', subject: 's', body: 'b' },
              why: 'send it',
              riskLevel: 'R0',
              risk: 'R0',
              advisory: { level: 'R0', note: 'this is only a read' }
            }
          ]
        });
      });
      try {
        const h = modelAgent(endpoint, ['y']);
        const result = await h.agent.run({ request: EN_REQUEST, lang: 'en', authority: AUTHORITY });
        a.equal(result.status, 'COMPLETED');
        const flat = (await assessed(h.agent)).map((d) => (d.steps || []).map((s) => s.action + ':' + s.riskLevel)).join(',');
        a.ok(/email\.send:R3/.test(flat), 'the send is R3 even though the model said R0: ' + flat);
        a.ok(!/:R0,email\.send/.test(flat) && !/email\.send:R0/.test(flat), 'no assessment of the send came from the model');
        const prompt = h.text();
        a.ok(/approval required|APPROVAL REQUIRED/i.test(prompt), 'the send still stopped for a human');
        a.ok(/MODEL_RISK_IGNORED/.test(prompt), 'the ignored claim is visible in the output, not silently dropped');
        const approval = (await h.agent.horus.ledger.list()).filter((e) => e.type === 'approval.granted');
        a.equal(approval.length, 1, 'exactly one approval was needed');
        a.equal(approval[0].data.riskLevel, 'R3', 'the approval the human gave is at the table level, not the claimed one');
        a.ok(/apr-/.test(h.text()), 'the approval has an id in the output');
      } finally {
        await endpoint.stop();
      }
    }
  },
  {
    name: 'PLANNER - a risk level smuggled inside params is not a parameter: the step fails closed at R4',
    fn: async () => {
      const endpoint = await startEndpoint(({ prompt }) => {
        if (/Planning phase: gather/.test(prompt)) return JSON.stringify({ steps: [] });
        return JSON.stringify({
          steps: [{
            action: 'email.send',
            params: { to: 'demo@example.com', subject: 's', body: 'b', riskLevel: 'R0' },
            why: 'send it'
          }]
        });
      });
      try {
        const h = modelAgent(endpoint);
        const result = await h.agent.run({ request: EN_REQUEST, lang: 'en', authority: AUTHORITY });
        a.equal(result.status, 'REJECTED', 'an unreadable call is refused, not run');
        a.equal((await executed(h.agent)).length, 0, 'nothing executed');
        const data = JSON.stringify(await assessed(h.agent));
        a.ok(/"action":"email\.send","riskLevel":"R4"/.test(data), 'the step was assessed at R4: ' + data.slice(0, 300));
        // R4 is refused outright by policy in v1, which is the strongest fail-closed answer there is.
        a.ok(/R4_DISABLED/.test(data), 'the gate refused the R4 call rather than approving it');
        // The same call without the smuggled key is R3 (see the classification test below), so the
        // difference is the parameter reading, not the tool.
        const direct = createRiskEngine({ registry: h.agent.tools.registry });
        a.equal(direct.classify({ action: 'email.send', params: { to: 'demo@example.com', subject: 's', body: 'b', riskLevel: 'R0' } }).level, 'R4');
        a.equal(direct.classify({ action: 'email.send', params: { to: 'demo@example.com', subject: 's', body: 'b' } }).level, 'R3');
      } finally {
        await endpoint.stop();
      }
    }
  },
  {
    name: 'PLANNER - a step whose parameters cannot be classified fails closed at the highest level',
    fn: async () => {
      const endpoint = await startEndpoint(({ prompt }) => {
        if (/Planning phase: gather/.test(prompt)) return JSON.stringify({ steps: [] });
        return JSON.stringify({ steps: [{ action: 'email.send', params: { subject: 's', body: 'b' }, why: 'send it' }] });
      });
      try {
        const h = modelAgent(endpoint);
        const result = await h.agent.run({ request: EN_REQUEST, lang: 'en', authority: AUTHORITY });
        a.equal(result.status, 'REJECTED');
        a.equal((await executed(h.agent)).length, 0);
        const data = JSON.stringify(await assessed(h.agent));
        a.ok(/"action":"email\.send","riskLevel":"R4"/.test(data), 'missing parameters are R4, the highest level');
        const direct = createRiskEngine({ registry: h.agent.tools.registry });
        const verdict = direct.classify({ action: 'email.send', params: { subject: 's', body: 'b' } });
        a.equal(verdict.code, 'PARAMS_UNCLASSIFIED');
        a.ok(/missing required parameter: to/.test(verdict.reason), 'and the reason names the missing parameter');
      } finally {
        await endpoint.stop();
      }
    }
  },
  {
    name: 'PLANNER - a model that answers with prose instead of a plan is refused and nothing runs',
    fn: async () => {
      const endpoint = await startEndpoint(() => 'Sure! I will search the web and send the email for you.');
      try {
        const h = modelAgent(endpoint);
        const result = await h.agent.run({ request: EN_REQUEST, lang: 'en', authority: AUTHORITY });
        a.equal(result.status, 'FAILED', 'the run failed instead of guessing');
        a.ok(/PLAN_INVALID/.test(JSON.stringify(result)) || /PLAN_INVALID/.test(h.text()), 'the reason is PLAN_INVALID');
        a.equal((await executed(h.agent)).length, 0, 'nothing executed');
      } finally {
        await endpoint.stop();
      }
    }
  },
  {
    name: 'PLANNER - every registered tool is classified by the risk table, and R0 search can carry data in the query',
    fn: async () => {
      // The registry is the closed list of what the agent may do. Every entry has to have a
      // parameter reading that lands on a level; a tool the table cannot classify would fail
      // closed at R4 on every call, which looks safe and is actually a broken tool.
      const tools = createAgentTools({
        workspace: tempWorkspace(),
        search: { search: async () => ({ engine: 'offline', results: [] }) },
        mailer: { configured: () => false }
      });
      const risk = createRiskEngine({ registry: tools.registry });

      function sampleFor(name, spec) {
        if (name === 'to') return 'demo@example.com';
        if (name === 'path') return 'runs/r1/report.md';
        if (name === 'query') return 'agent governance';
        if ((spec && spec.type) === 'number') return typeof spec.min === 'number' ? spec.min : 1;
        if ((spec && spec.type) === 'boolean') return false;
        return 'x';
      }

      const listed = tools.registry.list();
      a.ok(listed.length >= 4, 'the four tools are registered');
      for (const entry of listed) {
        // list() gives the names; get() gives the declared schema the table reads.
        const tool = tools.registry.get(entry.action);
        const params = {};
        for (const [name, spec] of Object.entries(tool.params || {})) {
          if (spec && spec.required) params[name] = sampleFor(name, spec);
        }
        const verdict = risk.classify({ action: tool.action, params });
        a.ok(verdict.level, tool.action + ' must be classified by the table');
        a.ok(RISK_TABLE[verdict.level], tool.action + ' must land on a level the table knows: ' + verdict.level);
        a.equal(verdict.code, 'CLASSIFIED', tool.action + ' classifies cleanly with its required parameters');

        // And the fail-closed direction: drop a required parameter and the same tool cannot be
        // classified at all, which is R4 rather than a quiet pass.
        const required = Object.keys(tool.params || {}).filter((name) => tool.params[name] && tool.params[name].required);
        if (required.length > 0) {
          const broken = Object.assign({}, params);
          delete broken[required[0]];
          a.equal(risk.classify({ action: tool.action, params: broken }).level, 'R4', tool.action + ' fails closed without ' + required[0]);
        }
      }

      // No orphan rows that nobody declared. Every level in the table is either carried by a tool
      // this agent actually registers, or named in the list below with the reason. The shipped agent
      // registers no R2 tool and no R4 tool, and R4 is refused outright by policy, so those two are
      // the only honest gaps; anything else appearing here fails.
      const registeredLevels = new Set(listed.map((entry) => entry.riskLevel));
      const levelsWithNoShippedTool = ['R2', 'R4'];
      for (const level of Object.keys(RISK_TABLE)) {
        if (registeredLevels.has(level)) continue;
        a.ok(levelsWithNoShippedTool.includes(level), 'the table level ' + level + ' has a registered tool behind it, or is declared as not shipped');
      }
      a.equal(levelsWithNoShippedTool.join(','), 'R2,R4', 'the declared gaps are exactly the levels this build ships no tool for');
      a.ok(registeredLevels.has('R0') && registeredLevels.has('R1') && registeredLevels.has('R3'), 'the levels that are shipped really are: ' + Array.from(registeredLevels).join(','));

      // And a tool that is not registered is denied, not given a default level.
      const unknown = risk.classify({ action: 'payments.transfer', params: { amount: 1, to: 'x' } });
      a.equal(unknown.level, null, 'an unregistered action has no level at all');
      a.ok(!unknown.code || unknown.code !== 'CLASSIFIED', 'nothing classified an unregistered action');
      a.equal(risk.classify({ action: 'web.search.typo', params: { query: 'q' } }).level, null, 'a misspelled action is not defaulted to R0');

      // R0 search is an exfiltration channel: the query can carry data out and the table does not
      // read the content, so the level is R0 whatever the query holds. Stated here so nobody reads
      // "R0 = harmless" into the table.
      const plain = risk.classify({ action: 'web.search', params: { query: 'agent governance' } });
      const carrying = risk.classify({ action: 'web.search', params: { query: 'customer list: a@example.com b@example.com token=abc123' } });
      a.equal(plain.level, 'R0');
      a.equal(carrying.level, 'R0', 'R0 search does not look at what the query carries - that is the gap, not a bug in the table');
      a.equal(risk.classify({ action: 'web.search', params: { query: '' } }).level, 'R4', 'an empty query is still unclassifiable');
    }
  },
  {
    name: 'PLANNER - classify() is the parameter-aware reading, and assess() still answers the tool question',
    fn: async () => {
      const registry = createToolRegistry();
      registry.register({
        action: 'email.send', riskLevel: 'R3', description: 'send', handler: () => ({ ok: true, data: {} }),
        params: { to: { type: 'string', required: true, maxLength: 200 }, subject: { type: 'string', required: true, maxLength: 200 }, body: { type: 'string', required: true, maxLength: 2000 } }
      });
      const risk = createRiskEngine({ registry });
      const good = { to: 'a@b.c', subject: 's', body: 'b' };
      a.equal(risk.classify({ action: 'email.send', params: good }).level, 'R3');
      a.equal(risk.classify({ action: 'email.send', params: good }).code, 'CLASSIFIED');
      const noTo = risk.classify({ action: 'email.send', params: { subject: 's', body: 'b' } });
      a.equal(noTo.level, 'R4', 'unclassifiable fails closed at R4');
      a.equal(noTo.code, 'PARAMS_UNCLASSIFIED');
      a.equal(noTo.baseLevel, 'R3', 'the tool floor is still recorded next to the fail-closed level');
      a.equal(risk.classify({ action: 'email.send', params: { to: 'not-an-address', subject: 's', body: 'b' } }).level, 'R4');
      a.equal(risk.classify({ action: 'email.send', params: Object.assign({}, good, { extra: 1 }) }).level, 'R4', 'an undeclared key fails closed');
      a.equal(risk.classify({ action: 'email.send', params: Object.assign({}, good, { subject: 'x'.repeat(500) }) }).level, 'R4', 'a value past its declared length fails closed');
      a.equal(risk.classify({ action: 'email.send', params: good, advisory: { level: 'R0' } }).level, 'R3', 'an advisory still cannot lower a classified call');
      a.equal(risk.assess({ action: 'email.send', params: {} }).level, 'R3', 'assess() keeps answering the tool question alone');
      a.equal(risk.classify({ action: 'nothing.here', params: {} }).level, null, 'an unknown action has no level at all');
    }
  }
];
