'use strict';
// Three defects that were real in what was published: clearing the state destroyed the record, a
// simulated send reported the verification level of a real one, and hashes could break in an RTL
// page. The first two are pinned here; the third is a layout fact and is checked in the browser.
const a = require('./assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { createAgent } = require('../agent/agent');
const { createScriptedApproval } = require('../agent/approval');
const { verifyChain } = require('../src/ledger');
const { humanKeyOptions } = require('./human');

const AUTHORITY = { kind: 'human', userId: 'user-wael' };
const EN_REQUEST = 'search for AI agent governance, write a report and email it to demo@example.com';

// The temp workspace is created and remembered by tests/tmp.js, which removes it on exit.
const tempWorkspace = require('./tmp').tempWorkspace;

function makeAgent(extra) {
  const lines = [];
  const agent = createAgent(Object.assign({
authorityFactory: (registry, keys, stores) => require('../src/local-authority').createLocalAuthority({ registry, humanPublicKeyPem: keys.humanPublicKeyPem, humanKeyFingerprint: keys.humanKeyFingerprint, rotateJournal: stores.rotateJournal, journal: stores.journal }),     userId: 'user-wael',
    workspace: tempWorkspace(),
    out: (line) => lines.push(String(line)),
    approval: createScriptedApproval({ answers: ['y', 'y', 'y'] }),
    env: {},
    mode: 'scripted'
  }, humanKeyOptions(), extra || {}));
  return { agent, lines, text: () => lines.join('\n') };
}

function readEvents(file) {
  return fs.readFileSync(file, 'utf8').split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l));
}

module.exports = [
  {
    name: 'DEFECT - clearing the state archives the chain, and the new chain names the head it continues from',
    fn: async () => {
      const workspace = tempWorkspace();
      const h = makeAgent({ workspace });
      const run = await h.agent.run({ request: EN_REQUEST, lang: 'en', authority: AUTHORITY });
      a.equal(run.status, 'COMPLETED');
      const before = h.agent.horus.ledger.verifyChain();
      a.ok(before.ok);
      a.ok(before.length > 3, 'there is a chain to archive');

      const cleared = await h.agent.clearState({ authority: AUTHORITY, lang: 'en' });
      a.equal(cleared.ok, true, 'the owner can clear the state');
      a.ok(/^state\/archive\/.+\.jsonl$/.test(String(cleared.archivedTo)), 'the ledger was archived, not deleted: ' + cleared.archivedTo);
      a.equal(cleared.previousHead, before.head, 'the old head is reported');

      // 1. the archived chain still verifies on its own
      const archived = readEvents(path.join(workspace, cleared.archivedTo));
      const archivedChain = verifyChain(archived);
      a.ok(archivedChain.ok, 'the archived chain verifies on its own');
      a.equal(archivedChain.head, before.head, 'and its head is the head we reported');
      a.equal(archived.length, before.length, 'no event was lost');

      // 2. the new chain starts with an event that links to the old head
      const fresh = makeAgent({ workspace });
      const events = (await fresh.agent.horus.ledger.list());
      a.ok(events.length >= 1, 'the new chain has its first event');
      a.equal(events[0].type, 'state.cleared');
      a.equal(events[0].data.previousHead, before.head, 'the new chain names the old head');
      a.equal(events[0].data.archivedTo, cleared.archivedTo);
      a.ok(events[0].data.riskLevel === 'R3', 'clearing is classified R3');
      const freshChain = fresh.agent.horus.ledger.verifyChain();
      a.ok(freshChain.ok, 'the new chain verifies');
      a.ok(freshChain.length < before.length, 'the live chain really did start again');

      // 2b. and the clear is visible over the socket: the process that asked for it and a second
      // process on the same workspace read the same chain, head and length, from the authority. A
      // clear that only the caller could see would be an authority and a file disagreeing again.
      const fromCaller = (await h.agent.horus.ledger.verify());
      const fromFresh = (await fresh.agent.horus.ledger.verify());
      a.equal(fromFresh.head, fromCaller.head, 'a second process reads the same head the caller does');
      a.equal(fromFresh.length, fromCaller.length, 'and the same length');
      a.equal(fromCaller.ok, true, 'and the chain it reads verifies');

      // 3. a caller who is not the owner is refused, and nothing is archived
      const other = await fresh.agent.clearState({ authority: { kind: 'human', userId: 'someone-else' } });
      a.equal(other.ok, false);
      a.equal(other.code, 'NOT_OWNER');
      const after = (await fresh.agent.horus.ledger.list());
      a.equal(after.filter((e) => e.type === 'state.cleared').length, 1, 'no second rotation happened');
      a.ok((await fresh.agent.horus.ledger.list()).some((e) => e.type === 'state.clear_denied'), 'the refusal is in the ledger');

      // and the agent that rotated refuses to keep running on a ledger it no longer holds
      const rotated = await h.agent.run({ request: EN_REQUEST, lang: 'en', authority: AUTHORITY });
      a.equal(rotated.status, 'REFUSED');
      a.equal(rotated.code, 'STATE_ROTATED');
    }
  },
  {
    name: 'DEFECT - a simulated send never reports V3 or above, and the report says it was not delivered',
    fn: async () => {
      const h = makeAgent();
      const run = await h.agent.run({ request: EN_REQUEST, lang: 'en', authority: AUTHORITY });
      a.equal(run.status, 'COMPLETED');
      const verifications = (await h.agent.horus.ledger.list())
        .filter((e) => e.type === 'verification.result' && e.data.action === 'email.send');
      a.ok(verifications.length >= 1, 'the send was verified');
      const level = verifications[0].data.level;
      a.ok(level === 'V1' || level === 'V2', 'a simulated send reports V2 at most, got ' + level);
      a.ok(!/^V[345]$/.test(String(level)), 'never V3, V4 or V5: ' + level);
      const text = h.text();
      a.ok(/not delivered/i.test(text), 'the report says it was not delivered: ' + text.split('\n').filter((l) => /email\.send/.test(l)).join(' | '));
      a.ok(/outbox/.test(text), 'and says where the message actually is');
    }
  },
  {
    // Found while checking the live page: a plan that carries an R3 step and an R1 step verified
    // both at the plan's level, so a file write was reported as OK (V4) - a security review that
    // never happened. The level is the step's own, from the table row for its own risk class.
    name: 'DEFECT - each step is verified at its own level, not at the plan\'s highest',
    fn: async () => {
      const h = makeAgent();
      const run = await h.agent.run({ request: EN_REQUEST, lang: 'en', authority: AUTHORITY });
      a.equal(run.status, 'COMPLETED');
      const levels = {};
      for (const event of (await h.agent.horus.ledger.list())) {
        if (event.type === 'verification.result') levels[event.data.action] = event.data.level;
      }
      a.equal(levels['files.write'], 'V2', 'an R1 write is verified at V2 data validity, got ' + levels['files.write']);
      a.equal(levels['web.search'], 'V1', 'an R0 search is verified at V1, got ' + levels['web.search']);
      a.equal(levels['email.send'], 'V2', 'a simulated send is capped at V2, got ' + levels['email.send']);
      const writeLine = h.text().split('\n').filter((line) => /files\.write/.test(line)).join(' | ');
      a.ok(!/V4/.test(writeLine), 'the terminal does not print V4 next to a file write: ' + writeLine);
    }
  }
];
