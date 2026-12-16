'use strict';
// The browser entry point. It wires the same agent and the same core to the browser adapters and
// exposes one small object to the page. Nothing here re-implements a rule: the risk table, the
// kernel, the gateway, the ledger and the tools are the files the CLI runs.
const { createAgent } = require('../agent/agent');
const { createLocalAuthority } = require('../src/local-authority');
const { buildTools } = require('../agent/tools');
const { createToolRegistry } = require('../src/registry');
const { createSearch } = require('../agent/search');
const { createMailer } = require('../agent/mailer');
const { createScriptedPlanner } = require('../agent/planner');
const port = require('../src/crypto-port');
const { canonical } = require('../src/canonical');
const { buildOperationStatement } = require('../src/statement');
const storage = require('../agent/storage');
const { RISK_TABLE } = require('../src/contracts');

const VERSION = '0.7.0';

// The page supplies the approval channel: a dialog that answers the same { ask(view) } shape the
// terminal prompt answers. No channel means no approval, and no approval means the task waits.
// The page's demo key. It is generated in the page, it never leaves the page, and it is gone when the
// tab closes: that is what a demo can honestly claim. Where a real human key lives in a browser is
// the owner's decision and is not made here, so this only exists when the caller supplies nothing.
function demoHumanKey() {
  const pair = port.generateKeyPair();
  const publicKeyPem = port.publicKeyPem(pair.publicKey);
  return {
    publicKeyPem,
    fingerprint: port.sha256(publicKeyPem).slice(0, 32),
    privateKey: pair.privateKey
  };
}

function demoSigner(human) {
  return async (fields) => {
    const body = buildOperationStatement(Object.assign({ operation: 'approve', now: new Date() }, fields));
    return { statement: body, signature: port.sign(canonical(body), human.privateKey) };
  };
}

// The demo's authority: an in-page kernel with a key generated in the page, gone when the tab
// closes. This is the one place a build keeps an in-process authority, and the page says so in both
// languages. Everything else in the node build talks to the authority process.
function createDemoAuthority(opts) {
  const options = opts || {};
  const registry = createToolRegistry();
  for (const def of buildTools({
    workspace: options.workspace || '/workspace',
    search: options.search || { search: async () => ({ engine: 'offline', results: [] }) },
    mailer: options.mailer || { send: async () => ({ response: 'demo', accepted: [] }) }
  })) registry.register(def);
  registry.seal();
  const human = options.humanKey || demoHumanKey();
  return createLocalAuthority({
    registry,
    userId: options.userId || 'user-browser',
    humanPublicKeyPem: human.publicKeyPem,
    humanKeyFingerprint: human.fingerprint
  });
}

function createBrowserAgent(opts) {
  const options = opts || {};
  const env = options.env || {};
  const human = options.humanKey || demoHumanKey();
  const signStatement = options.signStatement || demoSigner(human);
  const search = options.search || createSearch({ env, provider: options.searchProvider || 'offline' });
  const mailer = options.mailer || createMailer({ env });
  const authority = options.authority || createDemoAuthority({
    // humanKey, not human: createDemoAuthority reads the key under that name, and passing it under
    // the other one made a second demo key, so the page signed as one human while its own authority
    // verified against another. Every gated step was refused with STATEMENT_BAD_SIGNATURE.
    workspace: options.workspace || '/workspace', humanKey: human, userId: options.userId, search, mailer
  });
  return createAgent({
    authority,
    humanKey: { publicKeyPem: human.publicKeyPem, fingerprint: human.fingerprint },
    signStatement,
    userId: options.userId || 'user-browser',
    workspace: options.workspace || '/workspace',
    out: options.out || function () {},
    env,
    mode: 'scripted',
    approvalChannel: 'browser',
    verifyHint: false,
    approval: options.approval || null,
    persist: options.persist !== false,
    search,
    mailer
  });
}

module.exports = {
  version: VERSION,
  createAgent: createBrowserAgent,
  createSearch,
  createMailer,
  createScriptedPlanner,
  riskTable: RISK_TABLE,
  port,
  storage
};
