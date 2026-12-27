#!/usr/bin/env node
'use strict';
// Bundles the page: the checker plus the HORUS ledger and its browser adapters, in one HTML file
// with no network of its own. Same technique as tools/bundle.js, a different entry.
var fs = require('fs');
var path = require('path');
var ROOT = path.join(__dirname, '..');
var ENTRY = 'pi-check/entry.js';
var TEMPLATE = path.join(__dirname, 'page.template.html');
var OUT = path.join(ROOT, 'docs', 'pi-check.html');

var SWAPS = {
  'src/adapters/crypto.node.js': 'src/adapters/crypto.browser.js',
  'agent/storage.node.js': 'agent/storage.browser.js'
};
var BUILTINS = ['crypto', 'fs', 'path', 'os', 'net', 'tls', 'http', 'https', 'url', 'util', 'stream',
  'child_process', 'readline', 'buffer', 'events', 'zlib', 'worker_threads', 'assert', 'timers', 'process'];

function norm(p) {
  var out = [];
  String(p).split('/').forEach(function (part) {
    if (!part || part === '.') return;
    if (part === '..') out.pop(); else out.push(part);
  });
  return out.join('/');
}
function resolveFile(id) {
  var c = [id, id + '.js', id + '.json', id + '/index.js'];
  for (var i = 0; i < c.length; i++) {
    var f = path.join(ROOT, c[i]);
    if (fs.existsSync(f) && fs.statSync(f).isFile()) return c[i];
  }
  return null;
}
function resolveId(fromId, spec) {
  if (!spec.startsWith('.')) {
    if (BUILTINS.indexOf(spec) >= 0 || spec.startsWith('node:')) {
      throw new Error('BROWSER_BUILD_NODE_IMPORT: ' + fromId + " requires '" + spec + "'");
    }
    throw new Error('BROWSER_BUILD_BARE_IMPORT: ' + fromId + " requires '" + spec + "'");
  }
  var dir = fromId.split('/').slice(0, -1).join('/');
  var id = norm(dir + '/' + spec);
  var swapped = SWAPS[id] || SWAPS[id + '.js'] || id;
  return resolveFile(swapped) || swapped;
}
function build() {
  var modules = new Map();
  var queue = [ENTRY];
  while (queue.length) {
    var id = queue.shift();
    if (modules.has(id)) continue;
    var file = path.join(ROOT, id);
    if (!fs.existsSync(file)) throw new Error('BROWSER_BUILD_MISSING: ' + id);
    if (id.endsWith('.json')) { modules.set(id, { id: id, json: JSON.parse(fs.readFileSync(file, 'utf8')) }); continue; }
    var source = fs.readFileSync(file, 'utf8');
    var rewritten = source.replace(/require\('([^']+)'\)/g, function (whole, spec) {
      var target = resolveId(id, spec);
      queue.push(target);
      return "require('" + target + "')";
    });
    modules.set(id, { id: id, source: rewritten });
  }
  var parts = ['(function (global) {', "  'use strict';", '  var defs = {};', '  var cache = {};',
    '  function define(id, fn) { defs[id] = fn; }', '  function require(id) {',
    '    if (cache[id]) return cache[id].exports;', '    var module = cache[id] = { exports: {} };',
    "    var fn = defs[id]; if (!fn) throw new Error('BROWSER_BUILD_MODULE_MISSING: ' + id);",
    '    fn(module, module.exports, require);', '    return module.exports;', '  }'];
  modules.forEach(function (mod, id) {
    if (mod.json !== undefined) {
      parts.push('  define(' + JSON.stringify(id) + ', function (module) {');
      parts.push('    module.exports = ' + JSON.stringify(mod.json) + ';');
      parts.push('  });');
    } else {
      parts.push('  define(' + JSON.stringify(id) + ', function (module, exports, require) {');
      parts.push(mod.source);
      parts.push('  });');
    }
  });
  parts.push('  global.HorusPi = require(' + JSON.stringify(ENTRY) + ');');
  parts.push('})(typeof globalThis !== "undefined" ? globalThis : this);');
  return { code: parts.join('\n'), count: modules.size };
}
var built = build();
var template = fs.readFileSync(TEMPLATE, 'utf8');
if (template.indexOf('<!--BUNDLE-->') < 0) throw new Error('the template has no <!--BUNDLE--> marker');
// A function replacement: the bundle contains "$" (in rule terms and regexes), and a string
// replacement would read "$'" as "everything after the match" and silently corrupt the page.
var html = template.replace('<!--BUNDLE-->', function () { return '<script>\n' + built.code + '\n</script>'; });
fs.writeFileSync(OUT, html, 'utf8');
console.log('wrote ' + path.relative(ROOT, OUT) + ' · ' + built.count + ' modules · ' + (Buffer.byteLength(html, 'utf8') / 1024).toFixed(1) + ' KB');
