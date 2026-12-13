'use strict';
// Node implementation of the storage port: the only file in agent/ that touches the filesystem.
// A browser build swaps this one file for memory or IndexedDB and the tools, the queue and the
// ledger export keep working, because none of them call fs directly.
const fs = require('fs');
const path = require('path');

module.exports = {
  name: 'node',
  runtime: 'node',
  sep: path.sep,
  resolve(base, rel) { return path.resolve(base, rel); },
  dirname(p) { return path.dirname(p); },
  basename(p) { return path.basename(p); },
  isAbsolute(p) { return path.isAbsolute(p); },
  relative(from, to) { return path.relative(from, to); },
  cwd() { return process.cwd(); },
  exists(p) { return fs.existsSync(p); },
  readText(p) { return fs.readFileSync(p, 'utf8'); },
  writeText(p, text) {
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, text, 'utf8');
  },
  mkdirp(p) { fs.mkdirSync(p, { recursive: true }); },
  remove(p) { if (fs.existsSync(p)) fs.unlinkSync(p); },
  list(p) { return fs.existsSync(p) ? fs.readdirSync(p) : []; }
};
