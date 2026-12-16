'use strict';
// Structural rules from section 10 of the document, plus the build constraints:
// no dependencies, no build step, no network at run time, no Pi in Core v1.
//
// What these scans prove and what they do not: they are text scans over the project's own files, so
// they catch a new import written the ordinary way and they prove nothing about code outside the
// project. The execution ticket and the kernel key are ordinary modules, so anything running in the
// same Node process can require() them. The separation here is a design boundary enforced by these
// scans and by review, not a sandbox. The review packet says both things in its limits.
const a = require('./assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const SRC = path.join(ROOT, 'src');

function readAll(dir) {
  return fs.readdirSync(dir)
    .filter((f) => f.endsWith('.js'))
    .map((f) => ({ name: f, text: fs.readFileSync(path.join(dir, f), 'utf8') }));
}

module.exports = [
  {
    name: 'BOUNDARY - only authority-kernel reaches the signing key',
    fn: async () => {
      const files = readAll(SRC);
      const importers = files.filter((f) => f.text.includes("require('./keys')")).map((f) => f.name);
      a.equal(importers.join(','), 'kernel.js', 'found: ' + importers.join(','));
    }
  },
  {
    name: 'BOUNDARY - the agent side (orchestrator, intent, planning) does not import the kernel, policy or risk engines',
    fn: async () => {
      const files = readAll(SRC);
      for (const name of ['orchestrator.js', 'intent.js']) {
        const file = files.find((f) => f.name === name);
        a.ok(file, name + ' exists');
        for (const forbidden of ['./kernel', './policy', './risk', './keys', './aocs']) {
          a.ok(!file.text.includes("require('" + forbidden + "')"), name + ' must not import ' + forbidden);
        }
      }
    }
  },
  {
    name: 'BOUNDARY - AOCS is not reachable from the orchestrator',
    fn: async () => {
      const orchestrator = fs.readFileSync(path.join(SRC, 'orchestrator.js'), 'utf8');
      a.ok(!orchestrator.includes('aocs'));
      // AOCS is authority-side now: the wiring that builds it is src/local-authority.js (the demo and
      // the kernel's own tests) and authority/server.js (the daemon). The pipeline takes the verdicts
      // from the facade and never builds one.
      const builders = ['src/local-authority.js', 'authority/server.js'].map((rel) => ({
        rel, text: fs.readFileSync(path.join(ROOT, rel), 'utf8')
      }));
      for (const file of builders) {
        a.ok(file.text.includes("require('./aocs')") || file.text.includes("require('../src/aocs')"), file.rel + ' builds AOCS');
      }
      const pipeline = fs.readFileSync(path.join(SRC, 'pipeline.js'), 'utf8');
      a.ok(!pipeline.includes("require('./aocs')"), 'the pipeline does not build AOCS any more');
    }
  },
  {
    name: 'BUILD - zero dependencies, no build step, plain node',
    fn: async () => {
      const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
      a.equal(Object.keys(pkg.dependencies || {}).length, 0);
      a.equal(pkg.devDependencies, undefined);
      a.equal(pkg.scripts.test, 'node tests/run.js');
      a.ok(!JSON.stringify(pkg).includes('typescript'));
      a.ok(!JSON.stringify(pkg).includes('pnpm'));
      const files = readAll(SRC);
      for (const f of files) {
        const requires = (f.text.match(/require\('([^']+)'\)/g) || []).map((s) => s.replace(/require\('|'\)/g, ''));
        for (const r of requires) {
          const isLocal = r.startsWith('./');
          const isBuiltin = ['crypto', 'fs', 'path', 'assert'].includes(r);
          a.ok(isLocal || isBuiltin, f.name + ' requires something outside node builtins: ' + r);
        }
      }
    }
  },
  {
    name: 'BUILD - no network calls at run time',
    fn: async () => {
      const files = readAll(SRC);
      const banned = ["require('http')", "require('https')", "require('net')", 'fetch(', 'XMLHttpRequest', 'WebSocket'];
      for (const f of files) {
        for (const b of banned) {
          a.ok(!f.text.includes(b), f.name + ' contains ' + b);
        }
      }
    }
  },
  {
    name: 'BUILD - Pi Network is not in Core v1 at all',
    fn: async () => {
      const files = readAll(SRC);
      for (const f of files) {
        a.ok(!/pi[_-]?network|minepi|PiBrowser|piAuth/i.test(f.text), f.name + ' mentions Pi');
      }
    }
  },
  {
    name: 'DEMO - the single-file HTML demo exists and loads nothing from the network',
    fn: async () => {
      const demoPath = path.join(ROOT, 'demo', 'horus-demo.html');
      a.ok(fs.existsSync(demoPath), 'demo/horus-demo.html exists');
      const html = fs.readFileSync(demoPath, 'utf8');
      a.ok(!/<script[^>]+src=/i.test(html), 'no external script tags');
      a.ok(!/<link[^>]+href="http/i.test(html), 'no external stylesheets');
      a.ok(!/https?:\/\/[^\s"'<>]+\.(js|css)/i.test(html), 'no remote assets');
      a.ok(html.includes('dir="rtl"'), 'the demo is right to left');
      a.ok(/viewport/.test(html), 'the demo is built for a phone screen');
    }
  },
  {
    name: 'README - the Arabic README explains how to run the tests and what the core does not do',
    fn: async () => {
      const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
      a.ok(readme.includes('node tests/run.js'), 'says how to run the tests');
      a.ok(/لا يفعل|لا يقوم|ما لا/.test(readme), 'has an honest section on what it does not do');
      a.ok(readme.length > 800);
    }
  }
];
