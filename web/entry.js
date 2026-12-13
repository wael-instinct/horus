'use strict';
// The browser entry point. It wires the same agent and the same core to the browser adapters and
// exposes one small object to the page. Nothing here re-implements a rule: the risk table, the
// kernel, the gateway, the ledger and the tools are the files the CLI runs.
const { createAgent } = require('../agent/agent');
const { createSearch } = require('../agent/search');
const { createMailer } = require('../agent/mailer');
const { createScriptedPlanner } = require('../agent/planner');
const port = require('../src/crypto-port');
const storage = require('../agent/storage');
const { RISK_TABLE } = require('../src/contracts');

const VERSION = '0.5.0';

// The page supplies the approval channel: a dialog that answers the same { ask(view) } shape the
// terminal prompt answers. No channel means no approval, and no approval means the task waits.
function createBrowserAgent(opts) {
  const options = opts || {};
  const env = options.env || {};
  return createAgent({
    userId: options.userId || 'user-browser',
    workspace: options.workspace || '/workspace',
    out: options.out || function () {},
    env,
    mode: 'scripted',
    approvalChannel: 'browser',
    verifyHint: false,
    approval: options.approval || null,
    persist: options.persist !== false,
    search: options.search || createSearch({ env, provider: options.searchProvider || 'offline' }),
    mailer: options.mailer || createMailer({ env })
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
