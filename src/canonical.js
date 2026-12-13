'use strict';
// Canonical JSON + SHA-256. Used for signing and for the ledger hash chain.
const port = require('./crypto-port');

function canonical(value) {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}

function sha256(text) {
  return port.sha256(text);
}

function shortHash(h) {
  return typeof h === 'string' ? h.slice(0, 12) : '';
}

module.exports = { canonical, sha256, shortHash };
