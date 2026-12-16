'use strict';
// The runtime boundary, enforced rather than hoped for.
//
// The core is meant to run in Node today and in a browser later without a rewrite, and it is meant
// to know nothing about a blockchain. Those are two claims, so they get two tests that read the
// source instead of trusting a comment.
const a = require('./assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const SRC = path.join(ROOT, 'src');
const AGENT = path.join(ROOT, 'agent');

function walk(dir, out) {
  const found = out || [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, found);
    else if (entry.name.endsWith('.js')) found.push(full);
  }
  return found;
}

const NODE_BUILTINS = [
  'crypto', 'fs', 'path', 'os', 'net', 'http', 'https', 'url', 'util', 'stream', 'child_process',
  'readline', 'buffer', 'events', 'zlib', 'worker_threads', 'assert', 'timers', 'process'
];

function requiresOf(text) {
  return (text.match(/require\('([^']+)'\)/g) || []).map((s) => s.replace(/require\('|'\)/g, ''));
}

module.exports = [
  {
    name: 'RUNTIME - the core reaches no Node built-in directly; the crypto port is the only binding',
    fn: async () => {
      const files = walk(SRC);
      a.ok(files.length >= 10, 'the core files are there');
      const offenders = [];
      for (const file of files) {
        const rel = path.relative(ROOT, file);
        const text = fs.readFileSync(file, 'utf8');
        const requires = requiresOf(text);
        for (const name of requires) {
          if (NODE_BUILTINS.includes(name) || name.startsWith('node:')) {
            const allowed = rel === path.join('src', 'adapters', 'crypto.node.js');
            if (!allowed) offenders.push(rel + ' requires ' + name);
          }
        }
        const isAdapter = rel === path.join('src', 'adapters', 'crypto.node.js');
        const bannedWords = isAdapter ? ['__dirname', 'process.'] : ['Buffer.', '__dirname', 'process.'];
        for (const banned of bannedWords) {
          if (text.includes(banned)) offenders.push(rel + ' uses ' + banned);
        }
      }
      a.equal(offenders.join(' | '), '', 'the core must stay runtime-agnostic');
    }
  },
  {
    name: 'RUNTIME - the signing key and the crypto port are reachable from the places they should be, and nowhere else',
    fn: async () => {
      const files = walk(SRC);
      const keyImporters = files
        .filter((f) => fs.readFileSync(f, 'utf8').includes("require('./keys')"))
        .map((f) => path.relative(SRC, f))
        .sort();
      a.equal(keyImporters.join(','), 'kernel.js', 'only the kernel holds the signing key');

      const portImporters = files
        .filter((f) => fs.readFileSync(f, 'utf8').includes("require('./crypto-port')"))
        .map((f) => path.relative(SRC, f))
        .sort();
      // authority-facade.js is on the list because it turns the authority's public key PEM into a
      // key object for the gateway's signature check. It uses the port's public half only, and
      // only the kernel still imports keys.js.
      // cli-demo.js is the terminal walkthrough: it signs a statement with a key it generates for the
      // demo and never stores, which is the same path the CLI takes with an enrolled key.
      a.equal(portImporters.join(','), 'authority-facade.js,canonical.js,cli-demo.js,gateway.js,kernel.js,keys.js,pipeline.js,statement.js');

      const adapterImporters = files
        .filter((f) => fs.readFileSync(f, 'utf8').includes("require('./adapters/crypto.node')"))
        .map((f) => path.relative(SRC, f));
      a.equal(adapterImporters.join(','), 'crypto-port.js', 'one file binds a runtime, and it is the port');
    }
  },
  {
    name: 'RUNTIME - the agent layer touches the filesystem in one place, and the network only where it is meant to',
    fn: async () => {
      const files = walk(AGENT);
      a.ok(files.length >= 8, 'the agent files are there');
      const fsOffenders = [];
      const netOffenders = [];
      for (const file of files) {
        const rel = path.relative(ROOT, file);
        const text = fs.readFileSync(file, 'utf8');
        const isStorageAdapter = rel === path.join('agent', 'storage.node.js');
        const requires = requiresOf(text);
        if (!isStorageAdapter) {
          for (const name of requires) {
            if (['fs', 'node:fs', 'path', 'node:path', 'os'].includes(name)) fsOffenders.push(rel + ' requires ' + name);
          }
          if (text.includes('__dirname')) fsOffenders.push(rel + ' uses __dirname');
        }
        // The ui server is a listener on loopback and nothing else: it opens no outbound
        // connection, and the page it serves talks only to it.
        const mayUseNetwork = ['agent/model.js', 'agent/model.http.js', 'agent/search.js', 'agent/anchor.js', 'agent/mailer.relay.js', 'agent/ots.js', 'agent/ui-server.js', 'agent/remote-signer.js'].includes(rel);
        if (!mayUseNetwork) {
          for (const banned of ['fetch(', 'XMLHttpRequest', 'WebSocket', "require('https')", "require('http')"]) {
            if (text.includes(banned)) netOffenders.push(rel + ' uses ' + banned);
          }
        }
      }
      a.equal(fsOffenders.join(' | '), '', 'storage goes through the storage port');
      a.equal(netOffenders.join(' | '), '', 'only the model client and the search tool reach the network');
    }
  },
  {
    name: 'RUNTIME - nothing in the core or the agent knows a blockchain exists',
    fn: async () => {
      const files = walk(SRC).concat(walk(AGENT));
      const pattern = /pi[_-]?network|minepi|PiBrowser|piAuth|blockchain|ethereum|web3|wallet|ledger-chain-client/i;
      for (const file of files) {
        const rel = path.relative(ROOT, file);
        a.ok(!pattern.test(fs.readFileSync(file, 'utf8')), rel + ' mentions a blockchain or Pi');
      }
      a.ok(true);
    }
  },
  {
    name: 'RUNTIME - the demo page still loads nothing from the network and the package stays dependency-free',
    fn: async () => {
      const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
      a.equal(Object.keys(pkg.dependencies || {}).length, 0);
      a.equal(pkg.devDependencies, undefined);
      a.equal(pkg.scripts.agent, 'node agent/cli.js');
      const html = fs.readFileSync(path.join(ROOT, 'demo', 'horus-demo.html'), 'utf8');
      a.ok(!/<script[^>]+src=/i.test(html), 'the demo page is still one file');
    }
  }
];
