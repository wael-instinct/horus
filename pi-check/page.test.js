'use strict';
// Runs the page's own bundle in a sandbox with the browser globals it needs, so what is tested is
// the file that ships, not a description of it.
var fs = require('fs');
var path = require('path');
var vm = require('vm');
var assert = require('assert');

var PAGE = path.join(__dirname, '..', 'docs', 'pi-check.html');

function makeStorage() {
  var map = new Map();
  return {
    getItem: function (k) { return map.has(k) ? map.get(k) : null; },
    setItem: function (k, v) { map.set(k, String(v)); },
    removeItem: function (k) { map.delete(k); },
    clear: function () { map.clear(); },
    key: function (i) { return Array.from(map.keys())[i] || null; },
    get length() { return map.size; }
  };
}

function load(storage) {
  var html = fs.readFileSync(PAGE, 'utf8');
  var m = /<script>([\s\S]*?)<\/script>/.exec(html);
  if (!m) throw new Error('no bundle script block');
  var sandbox = {
    console: console, TextEncoder: TextEncoder, TextDecoder: TextDecoder,
    localStorage: storage, setTimeout: setTimeout, clearTimeout: clearTimeout,
    Date: Date, JSON: JSON, Math: Math
  };
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(m[1], sandbox, { timeout: 20000 });
  return sandbox.HorusPi;
}

var results = [];
function check(name, fn) {
  try { fn(); results.push(['ok  ', name]); }
  catch (err) { results.push(['FAIL', name + ' :: ' + err.message]); }
}

var storage = makeStorage();
var H = load(storage);

check('page bundle exposes the API', function () {
  assert.strictEqual(typeof H.analyze, 'function');
  assert.strictEqual(typeof H.approve, 'function');
  assert.strictEqual(typeof H.chain, 'function');
});

check('a scam message is danger', function () {
  var r = H.analyze('Claim 628 Pi now: enter your 24-word passphrase at http://waIlet-pinet.com');
  assert.strictEqual(r.verdict, 'danger');
});

check('an official warning is not flagged', function () {
  var r = H.analyze('Only enter your passphrase in wallet.pinet.com inside the Pi Browser. Never share it.');
  assert.ok(r.verdict === 'safe' || r.verdict === 'empty', 'got ' + r.verdict);
});

check('the chain verifies after checks', function () {
  var c = H.chain();
  assert.strictEqual(c.ok, true);
  assert.ok(c.length >= 2, 'length ' + c.length);
});

check('an approval is recorded', function () {
  var before = H.events().length;
  var res = H.approve('open_link', 'http://waIlet-pinet.com');
  assert.strictEqual(res.ok, true);
  assert.strictEqual(H.events().length, before + 1);
  var last = H.events()[H.events().length - 1];
  assert.strictEqual(last.type, 'approval');
  assert.strictEqual(last.data.action, 'open_link');
});

check('editing a ledger line breaks the chain', function () {
  var raw = storage.getItem('horus:fs:/workspace/pi-check/ledger.jsonl');
  assert.ok(raw && raw.length > 10, 'ledger not written to storage');
  var lines = raw.split('\n').filter(Boolean);
  var obj = JSON.parse(lines[lines.length - 1]);
  obj.data.action = 'something_else';
  lines[lines.length - 1] = JSON.stringify(obj);
  storage.setItem('horus:fs:/workspace/pi-check/ledger.jsonl', lines.join('\n') + '\n');
  var H2 = load(storage);
  var c = H2.chain();
  assert.strictEqual(c.ok, false, 'tampering was not detected');
});

check('the page has no network calls', function () {
  var html = fs.readFileSync(PAGE, 'utf8');
  assert.ok(!/fetch\(|XMLHttpRequest|https?:\/\/(?!github\.com\/wael-instinct)[a-z0-9.-]+\/[^"'\s]*\.(js|css)/i.test(html.replace(/https?:\/\/(wallet|kyc|chat|fireside|brainstorm|mine|develop|ecosystem)\.pinet\.com/g, '')),
    'found a network call or remote asset');
  assert.ok(!/<link[^>]+href="http/i.test(html), 'remote stylesheet');
});

var failed = results.filter(function (r) { return r[0] === 'FAIL'; }).length;
results.forEach(function (r) { console.log(r[0] + ' ' + r[1]); });
console.log(failed ? failed + ' failed' : 'all ' + results.length + ' passed');
process.exitCode = failed ? 1 : 0;
