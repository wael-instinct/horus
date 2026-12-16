'use strict';
// The hardening pass, tested where it matters: the key that signs is the key that was published,
// the clock cannot be walked backwards, and an anchor can be checked later without the machine.
const a = require('./assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { createAgent } = require('../agent/agent');
const { createAnchor, checkAnchor } = require('../agent/anchor');
const { createClockGuard } = require('../agent/clock');

const { createOts } = require('../agent/ots');
const port = require('../src/crypto-port');
const { verifyChain } = require('../src/ledger');
const { humanKeyOptions } = require('./human');

const AUTHORITY = { kind: 'human', userId: 'user-wael' };
const REQUEST = 'search for AI agent governance and write a report';

// The temp workspace is created and remembered by tests/tmp.js, which removes it on exit.
const tempWorkspace = require('./tmp').tempWorkspace;

function makeAgent(extra) {
  const workspace = extra && extra.workspace ? extra.workspace : tempWorkspace();
  const lines = [];
  const agent = createAgent(Object.assign({
authorityFactory: (registry, keys, stores) => require('../src/local-authority').createLocalAuthority({ registry, humanPublicKeyPem: keys.humanPublicKeyPem, humanKeyFingerprint: keys.humanKeyFingerprint, rotateJournal: stores.rotateJournal, journal: stores.journal }),     userId: 'user-wael',
    workspace,
    out: (line) => lines.push(String(line)),
    env: {},
    mode: 'scripted',
    approval: { ask: async () => true }
  }, humanKeyOptions(), extra || {}));
  return { agent, workspace, lines, text: () => lines.join('\n') };
}

// A block source that answers like the public API, so the suite stays offline.
function fakeBlockSource(overrides) {
  const block = Object.assign({
    id: '00000000000000000000a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6',
    height: 980000,
    timestamp: 1797000000
  }, overrides || {});
  const calls = [];
  const transport = async (url) => {
    calls.push(url);
    if (/tip\/hash$/.test(url)) {
      return { ok: true, status: 200, headers: { get: () => 'Sun, 13 Dec 2026 19:40:00 GMT' }, text: async () => block.id + '\n' };
    }
    return { ok: true, status: 200, headers: { get: () => null }, text: async () => JSON.stringify(block) };
  };
  return { transport, block, calls };
}

module.exports = [
  {
    name: 'KEYS - one kernel key per workspace, kept across processes, with a stable fingerprint',
    fn: async () => {
      const workspace = tempWorkspace();
      // Real agents, no in-process authority: the claim is about the workspace's authority process,
      // and two of them in one workspace have to reach the same one. The private key is not on disk
      // any more (design 4b, and REVIEW2 #4 holds that); what is shared is the authority's key, and
      // the public half is what a reader can check against.
      const make = (ws) => createAgent(Object.assign({
        userId: 'user-wael', workspace: ws, out: () => {}, env: {}, mode: 'scripted', approval: { ask: async () => true }
      }, humanKeyOptions()));
      const first = { agent: make(workspace) };
      const second = { agent: make(workspace) };
      a.equal(first.agent.kernelKeyInfo.fingerprint, second.agent.kernelKeyInfo.fingerprint, 'two agents in one workspace share the key');
      a.ok(fs.existsSync(first.agent.kernelKeyInfo.publicPath), 'the public key is on disk');
      a.equal(fs.existsSync(path.join(workspace, 'state', 'kernel-key.pem')), false, 'and no private key file is');

      const other = { agent: make(tempWorkspace()) };
      a.notEqual(other.agent.kernelKeyInfo.fingerprint, first.agent.kernelKeyInfo.fingerprint, 'a different workspace has a different key');

    }
  },
  {
    name: 'KEYS - an export verifies against the published key, and a re-signed one does not',
    fn: async () => {
      const workspace = tempWorkspace();
      const run = makeAgent({ workspace });
      const result = await run.agent.run({ request: REQUEST, lang: 'en', authority: AUTHORITY });
      a.equal(result.status, 'COMPLETED');

      const exported = JSON.parse(fs.readFileSync(path.join(workspace, 'runs', result.runId, 'ledger.json'), 'utf8'));
      const publishedPem = fs.readFileSync(run.agent.kernelKeyInfo.publicPath, 'utf8');
      a.equal(exported.attestation.publicKeyPem.trim(), publishedPem.trim(), 'the export carries the published key');

      const good = port.verify(exported.attestation.body, port.publicKeyFromPem(publishedPem), exported.attestation.signature);
      a.equal(good, true, 'the signature verifies with the published key');

      // The attack this check exists for: rewrite the history and sign it again with a new key.
      const otherWorkspace = tempWorkspace();
      const other = makeAgent({ workspace: otherWorkspace });
      // A kernel will not attest a head it does not have, so the forgery is made by another
      // kernel over its own real head: the point is the key, not a made-up number.
      let mismatched = null;
      try {
        await other.agent.horus.authority.attest({
          what: 'run-export', head: 'deadbeef', length: 1, at: new Date().toISOString(), authority: AUTHORITY
        });
      } catch (err) { mismatched = err; }
      a.ok(mismatched && /ATTEST_MISMATCH/.test(mismatched.message), 'a head the ledger does not have is refused: ' + String(mismatched && mismatched.message));

      // The kernel signs what it read, not what it was told: no head in, the ledger's head out.
      const otherLedger = (await other.agent.horus.ledger.verify());
      const own = await other.agent.horus.authority.attest({ what: 'ledger-head', at: new Date().toISOString(), authority: AUTHORITY });
      const ownBody = JSON.parse(own.body);
      a.equal(ownBody.head, otherLedger.head, 'the signed head is the ledger head');
      a.equal(ownBody.length, otherLedger.length, 'and the signed length is the ledger length');

      const otherHead = (await other.agent.horus.ledger.verify());
      const forged = await other.agent.horus.authority.attest({
        what: 'run-export',
        head: otherHead.head,
        length: otherHead.length,
        at: new Date().toISOString(),
        authority: AUTHORITY
      });
      const forgedOk = port.verify(forged.body, port.publicKeyFromPem(publishedPem), forged.signature);
      a.equal(forgedOk, false, 'a signature from another key is refused by the published one');

      // And an edit to the events is caught by the chain itself.
      const edited = JSON.parse(JSON.stringify(exported));
      edited.events[2].data = Object.assign({}, edited.events[2].data, { action: 'payments.transfer' });
      a.equal(verifyChain(edited.events).ok, false, 'the chain catches the edit');
    }
  },
  {
    name: 'CLOCK - a device clock behind the highest time seen refuses the run, and normal runs advance it',
    fn: async () => {
      const workspace = tempWorkspace();
      const h = makeAgent({ workspace });
      const first = await h.agent.run({ request: REQUEST, lang: 'en', authority: AUTHORITY });
      a.equal(first.status, 'COMPLETED', 'the first run is fine');

      // Somebody moves the clock back a day.
      const clockFile = h.agent.state.clock;
      const future = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
      fs.writeFileSync(clockFile, JSON.stringify({ highestSeen: future, updatedAt: future }) + '\n');

      const refused = await h.agent.run({ request: REQUEST, lang: 'en', authority: AUTHORITY });
      a.equal(refused.status, 'REFUSED', 'the run is refused');
      a.equal(refused.code, 'CLOCK_WENT_BACKWARDS');
      a.ok(/CLOCK_WENT_BACKWARDS/.test(h.text()), 'and it says why: ' + h.text().slice(-200));
      const recorded = (await h.agent.horus.ledger.list()).filter((event) => event.type === 'clock.refused');
      a.equal(recorded.length, 1, 'the refusal is in the chain');
      a.ok(recorded[0].data.highestSeen, 'with the time it refused against');

      // The guard itself advances with a normal clock.
      const guard = createClockGuard({ file: path.join(workspace, 'state', 'probe-clock.json') });
      const one = guard.check();
      a.ok(one.ok);
      const two = guard.check();
      a.ok(two.ok);
      a.ok(new Date(two.highestSeen).getTime() >= new Date(one.highestSeen).getTime(), 'the highest time never goes back');
    }
  },
  {
    name: 'ANCHOR - a record carries a block from a public chain, and the check catches a different chain',
    fn: async () => {
      const source = fakeBlockSource();
      const anchor = createAnchor({ transport: source.transport });
      const record = await anchor.record({ head: 'abc123', length: 4 });
      a.equal(record.head, 'abc123');
      a.equal(record.length, 4);
      a.equal(record.block.height, 980000);
      a.equal(record.block.hash, source.block.id);
      a.ok(/^20\d\d-\d\d-\d\dT/.test(record.block.time), 'the block time is an ISO date: ' + record.block.time);
      a.equal(record.block.serverDate, '2026-12-13T19:40:00.000Z', 'and the server clock is kept beside it');
      a.equal(source.calls.length, 2, 'one call for the tip, one for the block');

      const events = [1, 2, 3, 4].map((seq) => ({ seq, hash: seq === 4 ? 'abc123' : 'h' + seq }));
      a.equal(checkAnchor(record, events).ok, true, 'the anchored head is at position 4 of this chain');
      a.equal(checkAnchor(record, events.slice(0, 3)).ok, false, 'a chain that does not reach that position fails');
      const other = Object.assign({}, record, { head: 'something-else' });
      a.equal(checkAnchor(other, events).ok, false, 'a different head fails');
    }
  },
  {
    name: 'OTS - a digest is submitted to every calendar, and the proof is kept byte for byte',
    fn: async () => {
      const seen = [];
      const transport = async (url, init) => {
        seen.push({ url, body: init.body, headers: init.headers });
        if (url.includes('bob')) {
          return { ok: false, status: 503, headers: { get: () => null }, arrayBuffer: async () => new ArrayBuffer(0) };
        }
        const bytes = new Uint8Array([0xf0, 0x08, 0x9c, 0xa6, 0x42]);
        return {
          ok: true,
          status: 200,
          headers: { get: () => 'Sun, 13 Dec 2026 19:52:00 GMT' },
          arrayBuffer: async () => bytes.buffer
        };
      };
      const ots = createOts({ transport, calendars: ['https://alice.example/digest', 'https://bob.example/digest'] });
      const digest = 'a'.repeat(64);
      const stamped = await ots.stamp(digest);
      a.equal(seen.length, 2, 'both calendars were asked');
      a.equal(seen[0].body.length, 32, 'the body is the 32-byte digest, not its hex text');
      a.equal(stamped.accepted, 1, 'one accepted');
      a.equal(stamped.digest, digest);
      const good = stamped.proofs.find((row) => !row.error);
      a.equal(good.pending, true, 'the proof says it is pending a Bitcoin confirmation');
      a.equal(good.proofBase64, Buffer.from([0xf0, 0x08, 0x9c, 0xa6, 0x42]).toString('base64'), 'the proof is kept byte for byte');
      const failed = stamped.proofs.find((row) => row.error);
      a.ok(/OTS_HTTP_FAILED/.test(failed.error), 'a calendar that refuses is recorded, not hidden');

      let err = null;
      try { await createOts({ transport, calendars: ['https://bob.example/digest'] }).stamp(digest); } catch (e) { err = e; }
      a.ok(err && /OTS_ALL_CALENDARS_FAILED/.test(err.message), 'if every calendar refuses, it fails instead of pretending');

      err = null;
      try { await ots.stamp('not-a-digest'); } catch (e) { err = e; }
      a.ok(err && /OTS_BAD_DIGEST/.test(err.message), 'a bad digest is refused before any request');
    }
  },
  {
    // Finding 19, medium: state.clear is R3, and with no approval channel it archived and reset the
    // ledger without asking anybody.
    name: 'DEFECT - clearing the state without an approval channel is refused',
    fn: async () => {
      const workspace = tempWorkspace();
      // A real authority process, because the claim is about the state directory on disk: an
      // in-process authority keeps its chain in memory and would make the file assertion vacuous.
      const h = { agent: createAgent(Object.assign({
        userId: 'user-wael', workspace, out: () => {}, env: {}, mode: 'scripted', approval: null
      }, humanKeyOptions())) };
      const before = (await h.agent.horus.ledger.verify()).length;
      const result = await h.agent.clearState({ authority: AUTHORITY, lang: 'en' });
      a.equal(result.ok, false, 'the clear is refused: ' + JSON.stringify(result));
      a.equal(result.code, 'APPROVAL_UNAVAILABLE', 'and says why');
      a.equal((await h.agent.horus.ledger.verify()).length > before, true, 'the refusal is recorded on the chain that is still live');
      a.ok(fs.existsSync(path.join(workspace, 'state', 'ledger.jsonl')), 'the ledger file is still there');
      const archived = path.join(workspace, 'state', 'archive');
      a.equal(fs.existsSync(archived) ? fs.readdirSync(archived).length : 0, 0, 'and nothing was archived');
    }
  },
  {
    name: 'ANCHOR - the anchor is signed by the kernel, and records the highest time the workspace saw',
    fn: async () => {
      const workspace = tempWorkspace();
      const h = makeAgent({ workspace });
      await h.agent.run({ request: REQUEST, lang: 'en', authority: AUTHORITY });
      const chain = h.agent.horus.ledger.verifyChain();
      const clock = h.agent.clockGuard.check();
      const attestation = await h.agent.horus.authority.attest({
        what: 'ledger-anchor',
        head: chain.head,
        length: chain.length,
        at: '2026-12-13T19:40:00.000Z',
        block: { height: 980000, hash: 'abc', time: '2026-12-13T19:40:00.000Z' },
        authority: AUTHORITY
      });
      const publishedPem = fs.readFileSync(h.agent.kernelKeyInfo.publicPath, 'utf8');
      a.equal(port.verify(attestation.body, port.publicKeyFromPem(publishedPem), attestation.signature), true, 'the anchor signature verifies with the published key');
      const body = JSON.parse(attestation.body);
      a.equal(body.head, chain.head);
      a.equal(body.length, chain.length);
      a.ok(body.block && body.block.height === 980000, 'the block travels inside the signed body');
      a.ok(clock.ok && clock.highestSeen, 'the highest time seen is available next to the anchor');

      const attested = (await h.agent.horus.ledger.list()).filter((event) => event.type === 'ledger.attested' && event.data.what === 'ledger-anchor');
      a.equal(attested.length, 1, 'the attestation is itself an event in the chain');
      a.ok(h.agent.horus.ledger.verifyChain().ok, 'and the chain still verifies');
    }
  }
];
