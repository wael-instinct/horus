#!/usr/bin/env node
'use strict';
// A dependency-free bundler for the browser build.
//
// It reads the require graph from web/entry.js, swaps the three files that bind a runtime for their
// browser counterparts, and writes one self-contained HTML page. No npm, no transpiler, no build
// tool: this script and node are the whole toolchain, and the page it writes is committed, so a
// visitor needs neither.
//
//   node tools/bundle.js
//
// The swap table is the whole port. Everything else is the same code the CLI runs.
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const ENTRY = 'web/entry.js';
const TEMPLATE = path.join(ROOT, 'web', 'page.template.html');
const OUT = path.join(ROOT, 'docs', 'horus-browser.html');

const SWAPS = {
  'src/adapters/crypto.node.js': 'src/adapters/crypto.browser.js',
  'agent/storage.node.js': 'agent/storage.browser.js',
  'agent/mailer.smtp.js': 'web/mailer.none.js',
  'agent/model.http.js': 'web/model.none.js',
  // A page cannot spawn the authority, and it does not need to: the demo builds one in the page and
  // says so in both languages.
  'authority/spawn.js': 'authority/spawn.browser.js'
};

// Node built-ins are not available in a page, and reaching one from the core would mean the port is
// not real. The bundle refuses to build instead of emitting something that breaks at runtime.
const BUILTINS = [
  'crypto', 'fs', 'path', 'os', 'net', 'tls', 'http', 'https', 'url', 'util', 'stream',
  'child_process', 'readline', 'buffer', 'events', 'zlib', 'worker_threads', 'assert', 'timers', 'process'
];

function normalizeId(id) {
  const parts = String(id).split('/');
  const out = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') out.pop();
    else out.push(part);
  }
  return out.join('/');
}

// CommonJS resolution order: the id itself, then .js, then .json, then a directory index.
function resolveFile(id) {
  const candidates = [id, id + '.js', id + '.json', id + '/index.js'];
  for (const candidate of candidates) {
    if (fs.existsSync(path.join(ROOT, candidate)) && fs.statSync(path.join(ROOT, candidate)).isFile()) return candidate;
  }
  return null;
}

function resolveId(fromId, spec) {
  if (spec.startsWith('.')) {
    const dir = fromId.split('/').slice(0, -1).join('/');
    const id = normalizeId(dir + '/' + spec);
    const swapped = SWAPS[id] || SWAPS[id + '.js'] || id;
    return resolveFile(swapped) || swapped;
  }
  if (BUILTINS.includes(spec) || spec.startsWith('node:')) {
    throw new Error('BROWSER_BUILD_NODE_IMPORT: ' + fromId + " requires '" + spec + "', which a page cannot load");
  }
  throw new Error('BROWSER_BUILD_BARE_IMPORT: ' + fromId + " requires '" + spec + "'; only relative modules and JSON are bundled");
}

function build() {
  const modules = new Map();
  const queue = [ENTRY];
  while (queue.length > 0) {
    const id = queue.shift();
    if (modules.has(id)) continue;
    const file = path.join(ROOT, id);
    if (!fs.existsSync(file)) throw new Error('BROWSER_BUILD_MISSING: ' + id + ' is not a file');
    if (id.endsWith('.json')) {
      modules.set(id, { id, json: JSON.parse(fs.readFileSync(file, 'utf8')) });
      continue;
    }
    const source = fs.readFileSync(file, 'utf8');
    const rewritten = source.replace(/require\('([^']+)'\)/g, (whole, spec) => {
      const target = resolveId(id, spec);
      queue.push(target);
      return "require('" + target + "')";
    });
    modules.set(id, { id, source: rewritten });
  }

  const parts = [];
  parts.push('(function (global) {');
  parts.push("  'use strict';");
  parts.push('  var defs = {};');
  parts.push('  var cache = {};');
  parts.push('  function define(id, fn) { defs[id] = fn; }');
  parts.push('  function require(id) {');
  parts.push('    if (cache[id]) return cache[id].exports;');
  parts.push('    var module = cache[id] = { exports: {} };');
  parts.push('    var fn = defs[id];');
  parts.push("    if (!fn) throw new Error('BROWSER_BUILD_MODULE_MISSING: ' + id);");
  parts.push('    fn(module, module.exports, require);');
  parts.push('    return module.exports;');
  parts.push('  }');
  for (const [id, mod] of modules) {
    if (mod.json !== undefined) {
      parts.push('  define(' + JSON.stringify(id) + ', function (module) {');
      parts.push('    module.exports = ' + JSON.stringify(mod.json) + ';');
      parts.push('  });');
    } else {
      parts.push('  define(' + JSON.stringify(id) + ', function (module, exports, require) {');
      parts.push(mod.source);
      parts.push('  });');
    }
  }
  parts.push('  global.HorusBrowser = require(' + JSON.stringify(ENTRY) + ');');
  parts.push('})(typeof globalThis !== "undefined" ? globalThis : this);');
  return { code: parts.join('\n'), modules: Array.from(modules.keys()).sort() };
}

function main() {
  const built = build();
  const template = fs.readFileSync(TEMPLATE, 'utf8');
  if (!template.includes('<!--BUNDLE-->')) throw new Error('the template has no <!--BUNDLE--> marker');
  const html = template.replace('<!--BUNDLE-->', '<script>\n' + built.code + '\n</script>');
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(OUT, html, 'utf8');
  const kb = (Buffer.byteLength(html, 'utf8') / 1024).toFixed(1);
  console.log('wrote ' + path.relative(ROOT, OUT) + ' · ' + built.modules.length + ' modules · ' + kb + ' KB');
  for (const id of built.modules) console.log('  ' + id);
}

if (require.main === module) main();

module.exports = { build, resolveId, SWAPS };
