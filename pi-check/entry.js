'use strict';
// The page's entry point. It bundles the HORUS core's ledger and browser crypto port with the
// checker, so the log the page writes is the same hash-chained ledger the CLI writes: same
// computeHash, same verifyChain, same append-time tail check. Nothing here re-implements a chain.
var detector = require('./detector');
var storage = require('../agent/storage');
var persistence = require('../agent/persistence');
var ledgerModule = require('../src/ledger');

var LEDGER_FILE = '/workspace/pi-check/ledger.jsonl';
var LOCK_FILE = '/workspace/pi-check/ledger.lock';

var journal = persistence.createJournal({ file: LEDGER_FILE, lock: LOCK_FILE });
var ledger = ledgerModule.createLedger({ journal: journal, now: function () { return new Date(); } });

function append(type, data) {
  try {
    return { ok: true, event: ledger.append({ type: type, actor: 'pi-check', data: data }) };
  } catch (err) {
    return { ok: false, code: err && err.code ? err.code : 'LEDGER_ERROR', message: String(err && err.message ? err.message : err) };
  }
}

function analyze(text) {
  var result = detector.analyze(text);
  append('check', {
    verdict: result.verdict,
    score: result.score,
    reasons: result.reasons.filter(function (r) { return r.weight > 0; }).map(function (r) { return r.code; }),
    hosts: result.links.map(function (l) { return l.host; }),
    textLength: String(text || '').length
  });
  return result;
}

// The approval gate. Anything that would leave the page - opening a link, sharing a report - is
// recorded here first with what exactly was approved, so the log answers "what did I allow" and not
// only "what did the page decide".
function approve(what, detail) {
  return append('approval', { action: what, detail: String(detail || '').slice(0, 300) });
}

function refuse(what, detail) {
  return append('refusal', { action: what, detail: String(detail || '').slice(0, 300) });
}

function chain() {
  return ledger.verifyChain();
}

function events() {
  return ledger.list().map(function (e) {
    return { seq: e.seq, ts: e.ts, type: e.type, data: e.data, hash: e.hash };
  });
}

module.exports = {
  analyze: analyze,
  approve: approve,
  refuse: refuse,
  chain: chain,
  events: events,
  storagePersistent: storage.persistent === true,
  version: '1.0.0'
};
