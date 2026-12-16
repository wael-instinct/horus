'use strict';
// Browser implementation of the storage port. Same contract as agent/storage.node.js, so the tools,
// the queue, the ledger and the grants keep working with no change above this file.
//
// Two backing stores:
//   localStorage - when the page is served from http(s) or a file the browser allows it. The state
//                  then survives a reload, which is what makes "a grant you gave once still holds"
//                  true in a page and not only in a terminal.
//   memory       - a Map, used when localStorage throws (private mode, some embedded webviews,
//                  a sandboxed file). The page says which one is in use; nothing pretends.
//
// withLock is a plain call: JavaScript in a page is one thread, and there is no second process to
// interleave with. That is a real difference from the Node adapter, where the lock is a directory.
// sleepSync does nothing for the same reason.

const PREFIX = 'horus:fs:';
const SEP = '/';
const CWD = '/workspace';

const memory = new Map();

const persistent = (function () {
  try {
    const store = typeof localStorage !== 'undefined' ? localStorage : null;
    if (!store) return false;
    const probe = 'horus:probe';
    store.setItem(probe, '1');
    store.removeItem(probe);
    return true;
  } catch (err) {
    return false;
  }
})();

function readRaw(path) {
  if (persistent) {
    const value = localStorage.getItem(PREFIX + path);
    return value === null ? undefined : value;
  }
  return memory.get(path);
}

function writeRaw(path, text) {
  if (persistent) localStorage.setItem(PREFIX + path, text);
  else memory.set(path, text);
}

function deleteRaw(path) {
  if (persistent) localStorage.removeItem(PREFIX + path);
  else memory.delete(path);
}

function allPaths() {
  if (!persistent) return Array.from(memory.keys());
  const out = [];
  for (let i = 0; i < localStorage.length; i += 1) {
    const key = localStorage.key(i);
    if (key && key.indexOf(PREFIX) === 0) out.push(key.slice(PREFIX.length));
  }
  return out;
}

function normalize(path) {
  const parts = String(path || '').split('/');
  const out = [];
  for (const part of parts) {
    if (part === '' || part === '.') continue;
    if (part === '..') out.pop();
    else out.push(part);
  }
  return SEP + out.join(SEP);
}

module.exports = {
  name: 'browser',
  runtime: 'browser',
  persistent,
  sep: SEP,
  resolve(base, rel) {
    const value = String(rel === undefined || rel === null ? '' : rel);
    if (value.charAt(0) === SEP) return normalize(value);
    return normalize(String(base || CWD) + SEP + value);
  },
  dirname(path) {
    const text = String(path || '');
    const cut = text.lastIndexOf(SEP);
    return cut <= 0 ? SEP : text.slice(0, cut);
  },
  basename(path) {
    const text = String(path || '');
    const cut = text.lastIndexOf(SEP);
    return cut < 0 ? text : text.slice(cut + 1);
  },
  isAbsolute(path) {
    return String(path || '').charAt(0) === SEP;
  },
  relative(from, to) {
    const a = normalize(from).split(SEP).filter(Boolean);
    const b = normalize(to).split(SEP).filter(Boolean);
    let i = 0;
    while (i < a.length && i < b.length && a[i] === b[i]) i += 1;
    const up = a.slice(i).map(() => '..');
    return up.concat(b.slice(i)).join(SEP) || '';
  },
  cwd() {
    return CWD;
  },
  exists(path) {
    return readRaw(normalize(path)) !== undefined;
  },
  // A page store has no links: a key is a key, so the resolved path is the path.
  realpath(path) {
    const key = normalize(path);
    if (readRaw(key) === undefined) throw new Error('ENOENT: no such file in the page store: ' + path);
    return key;
  },
  lstat(path) {
    const key = normalize(path);
    if (readRaw(key) === undefined) throw new Error('ENOENT: no such file in the page store: ' + path);
    return { isSymbolicLink: false, isDirectory: false, isFile: true, size: String(readRaw(key)).length };
  },
  readText(path) {
    const value = readRaw(normalize(path));
    if (value === undefined) throw new Error('ENOENT: no such file in the page store: ' + path);
    return value;
  },
  // The page store is one string per key, so the last line is a split. Same contract as the node
  // adapter: null when there is nothing there.
  readLastLine(path) {
    const value = readRaw(normalize(path));
    if (value === undefined) return null;
    const lines = String(value).split('\n').filter((line) => line.trim() !== '');
    return lines.length === 0 ? null : lines[lines.length - 1];
  },
  writeText(path, text) {
    writeRaw(normalize(path), String(text));
  },
  writeTextExclusive(path, text) {
    const key = normalize(path);
    if (readRaw(key) !== null) {
      const err = new Error('EEXIST: ' + key + ' already exists');
      err.code = 'EEXIST';
      throw err;
    }
    writeRaw(key, String(text));
  },
  writeTextPrivate(path, text) {
    // A page has no file modes. Kept so the same code runs; the page says the store is readable by
    // anyone with the device.
    writeRaw(normalize(path), String(text));
  },
  mkdirp() {
    // A flat key space has no directories to create. Kept so callers do not have to care.
    return true;
  },
  remove(path) {
    deleteRaw(normalize(path));
  },
  list(path) {
    const dir = normalize(path);
    const prefix = dir === SEP ? SEP : dir + SEP;
    const seen = new Set();
    for (const full of allPaths()) {
      if (full.indexOf(prefix) !== 0) continue;
      const rest = full.slice(prefix.length);
      if (!rest) continue;
      seen.add(rest.split(SEP)[0]);
    }
    return Array.from(seen);
  },
  writeTextAtomic(path, text) {
    // One thread, one write: there is no reader that can see half of it.
    writeRaw(normalize(path), String(text));
    return normalize(path);
  },
  appendLine(path, line) {
    const target = normalize(path);
    const prior = readRaw(target);
    writeRaw(target, (prior === undefined ? '' : prior) + String(line) + '\n');
  },
  mtimeMs() {
    return Date.now();
  },

  // The page store has no cross-process lock: one page is one context, and a second tab is a
  // different context this code cannot see. The lock below is therefore an in-memory claim that
  // only serialises this context, and the store reports 'single-context' so the record says so.
  exclusiveLockSupport: 'single-context',
  createExclusive(p, contents) {
    const target = normalize(p);
    if (readRaw(target) !== undefined) return { ok: false, code: 'EEXIST', path: target };
    writeRaw(target, String(contents));
    return { ok: true, path: target };
  },
  rename(from, to) {
    const source = normalize(from);
    const target = normalize(to);
    const value = readRaw(source);
    if (value === undefined) throw new Error('ENOENT: no such key to rename: ' + source);
    writeRaw(target, value);
    deleteRaw(source);
    return target;
  },
  link(from, to) {
    const source = normalize(from);
    const target = normalize(to);
    const value = readRaw(source);
    if (value === undefined) throw new Error('ENOENT: no key to link: ' + source);
    if (readRaw(target) !== undefined) {
      const err = new Error('EEXIST: the link target already exists: ' + target);
      err.code = 'EEXIST';
      throw err;
    }
    writeRaw(target, value);
    return target;
  },
  pidAlive() {
    return { alive: false, known: false, note: 'a page has no process ids' };
  },
  size(path) {
    const value = readRaw(normalize(path));
    return value === undefined ? null : value.length;
  },
  withLock(lockPath, fn) {
    return fn();
  },
  pid() {
    return 0;
  },
  sleepSync() {
    return true;
  }
};
