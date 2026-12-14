'use strict';
// Node implementation of the storage port: the only file in agent/ that touches the filesystem.
// A browser build swaps this one file for memory or IndexedDB and the tools, the queue, the
// ledger and the schedule keep working, because none of them call fs directly.
//
// v0.3 adds the four primitives persistence needs, and they are all here rather than in a caller
// for the same reason: one file owns the filesystem.
//   writeTextAtomic - write a temp file in the same directory, then rename over the target, so a
//                     reader never sees half a file.
//   appendLine      - one O_APPEND write per line, the shape a hash-chained journal wants.
//   withLock        - a cross-process lock made of a directory, because mkdir is atomic.
//   sleepSync       - the lock retry needs a synchronous pause; there is no await inside a lock.
const fs = require('fs');
const path = require('path');

// Atomics.wait is the one dependency-free synchronous sleep available on the main thread.
const SLEEP_BUFFER = new Int32Array(new SharedArrayBuffer(4));

function sleepSync(ms) {
  const wait = Math.max(1, Math.floor(Number(ms) || 0));
  Atomics.wait(SLEEP_BUFFER, 0, 0, wait);
}

function ensureDirFor(file) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
}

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
  // The last non-empty line, read from the end of the file: one open, one small read, so an
  // append-time check does not have to parse the whole journal. A line longer than the window
  // comes back truncated, so the caller must be ready to fall back to a full read.
  readLastLine(p) {
    const fd = fs.openSync(p, 'r');
    try {
      const size = fs.fstatSync(fd).size;
      if (size === 0) return null;
      const window = Math.min(4096, size);
      const buffer = Buffer.alloc(window);
      fs.readSync(fd, buffer, 0, window, size - window);
      const lines = buffer.toString('utf8').split('\n').filter((line) => line.trim() !== '');
      return lines.length === 0 ? null : lines[lines.length - 1];
    } finally {
      fs.closeSync(fd);
    }
  },
  writeText(p, text) {
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, text, 'utf8');
  },
  mkdirp(p) { fs.mkdirSync(p, { recursive: true }); },
  // A key file is the one thing in the workspace that should not be world readable.
  writeTextPrivate(p, text) {
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, text, { encoding: 'utf8', mode: 0o600 });
    try { fs.chmodSync(p, 0o600); } catch (err) { /* the mode above already applied on creation */ }
  },
  remove(p) { if (fs.existsSync(p)) fs.unlinkSync(p); },
  list(p) { return fs.existsSync(p) ? fs.readdirSync(p) : []; },

  // Atomic replace: a temp file next to the target, then rename. A reader sees the old file or
  // the new one, never a partial write.
  writeTextAtomic(p, text) {
    ensureDirFor(p);
    const tmp = path.join(
      path.dirname(p),
      '.' + path.basename(p) + '.tmp-' + process.pid + '-' + Date.now() + '-' + Math.random().toString(16).slice(2)
    );
    fs.writeFileSync(tmp, text, 'utf8');
    try {
      fs.renameSync(tmp, p);
    } catch (err) {
      try { fs.unlinkSync(tmp); } catch (ignored) { /* the rename already told us why */ }
      throw err;
    }
    return p;
  },

  // One line, one append. A single O_APPEND write is not interleaved with another process's
  // append on the platforms this targets, which is what makes a JSONL journal safe to share.
  appendLine(p, line) {
    ensureDirFor(p);
    fs.appendFileSync(p, String(line) + '\n', 'utf8');
  },

  mtimeMs(p) {
    try { return fs.statSync(p).mtimeMs; } catch (err) { return null; }
  },

  // How strong the lock is on this runtime: a real file shared by every process, or one context.
  exclusiveLockSupport: 'process',

  // The lock is a FILE created with O_EXCL, which either creates it or fails: two processes cannot
  // both create it. It carries who holds it and when, so a lock left by a dead process can be told
  // apart from a lock a live one is working inside.
  createExclusive(p, contents) {
    ensureDirFor(p);
    try {
      fs.writeFileSync(p, String(contents), { encoding: 'utf8', flag: 'wx' });
      return { ok: true, path: p };
    } catch (err) {
      if (err.code === 'EEXIST') return { ok: false, code: 'EEXIST', path: p };
      return { ok: false, code: err.code || 'LOCK_UNAVAILABLE', path: p, reason: String(err && err.message ? err.message : err) };
    }
  },

  rename(from, to) {
    fs.renameSync(from, to);
    return to;
  },

  // Is a process id alive? process.kill(pid, 0) sends no signal and only reports reachability.
  // EPERM means the process exists and belongs to somebody else: that is ALIVE, and treating it as
  // dead would break a lock a live process is holding. ESRCH means it is gone. Anything else is
  // unknown, and unknown is reported as unknown rather than guessed.
  pidAlive(pid) {
    const id = Number(pid);
    if (!Number.isInteger(id) || id <= 0) return { alive: false, known: true };
    try {
      process.kill(id, 0);
      return { alive: true, known: true };
    } catch (err) {
      if (err.code === 'EPERM') return { alive: true, known: true, note: 'EPERM: exists, owned by another user' };
      if (err.code === 'ESRCH') return { alive: false, known: true };
      return { alive: false, known: false, code: err.code || 'UNKNOWN' };
    }
  },

  size(p) {
    try { return fs.statSync(p).size; } catch (err) { return null; }
  },

  // A cross-process lock: mkdir either creates the directory or fails with EEXIST, atomically.
  // The lock is removed in a finally, so an exception inside the critical section cannot leave it
  // held. A lock older than staleMs is treated as abandoned (a process that died inside it) and
  // stolen, which is the honest trade for a prototype: a stuck lock must not stop every future run.
  withLock(lockPath, fn, opts) {
    const options = opts || {};
    const timeoutMs = Number.isFinite(options.timeoutMs) ? options.timeoutMs : 15000;
    const staleMs = Number.isFinite(options.staleMs) ? options.staleMs : 30000;
    const startedAt = Date.now();
    let held = false;
    while (!held) {
      try {
        fs.mkdirSync(lockPath);
        held = true;
        break;
      } catch (err) {
        if (err.code !== 'EEXIST') throw err;
        const age = this.mtimeMs(lockPath);
        if (age !== null && Date.now() - age > staleMs) {
          try { fs.rmSync(lockPath, { recursive: true, force: true }); } catch (ignored) { /* another holder won the race */ }
          continue;
        }
        if (Date.now() - startedAt > timeoutMs) {
          throw new Error('LOCK_TIMEOUT: could not take ' + lockPath + ' within ' + timeoutMs + 'ms');
        }
        sleepSync(2 + Math.floor(Math.random() * 6));
      }
    }
    try {
      return fn();
    } finally {
      try { fs.rmSync(lockPath, { recursive: true, force: true }); } catch (ignored) { /* already gone */ }
    }
  },

  pid() { return process.pid; },
  sleepSync
};
