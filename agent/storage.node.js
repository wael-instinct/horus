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
  // The path with every link resolved, which is what a permission check has to compare: a symlink
  // inside the workspace that points at the key directory is not inside the workspace any more once
  // it is resolved. Throws when the path does not resolve, and a dangling link does not resolve.
  realpath(p) { return fs.realpathSync(p); },
  // The entry itself, links not followed, so a dangling link can be told apart from a missing file.
  lstat(p) {
    const st = fs.lstatSync(p);
    return { isSymbolicLink: st.isSymbolicLink(), isDirectory: st.isDirectory(), isFile: st.isFile(), size: st.size };
  },
  readText(p) { return fs.readFileSync(p, 'utf8'); },
  // A file that ships with the program rather than living in the workspace: the repo root is this
  // adapter's own directory, and nothing above the adapter needs to know that. It exists so a
  // runtime file can read a bundled asset (the page) without importing path or fs itself.
  asset(name) { return fs.readFileSync(path.join(__dirname, '..', String(name)), 'utf8'); },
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
  // Create, or fail because somebody else already did. Two processes starting together on an empty
  // workspace both try to make the kernel key; this is the one call that decides which of them owns
  // it, so the pair cannot be half of one key and half of another.
  writeTextExclusive(p, text, mode) {
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, text, { encoding: 'utf8', flag: 'wx', mode: typeof mode === 'number' ? mode : 0o600 });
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

  // The lock is a FILE whose content is its holder's token, put in place with link(2): the candidate
  // file is written complete first, then linked onto the lock path, and link either creates the path
  // or fails with EEXIST. O_EXCL alone would let a reader see an empty lock for a moment, and an
  // empty lock cannot be told from another process's; here the content is there from the instant the
  // path exists. Nothing in this file ever replaces an existing lock path: creation is link, and
  // putting a displaced lock back is link too, because rename would silently replace a lock another
  // process had just taken.
  createExclusive(p, contents) {
    ensureDirFor(p);
    const cand = p + '.cand-' + process.pid + '-' + Date.now() + '-' + Math.random().toString(16).slice(2);
    try {
      fs.writeFileSync(cand, String(contents), { encoding: 'utf8', flag: 'wx' });
    } catch (err) {
      return { ok: false, code: err.code || 'LOCK_UNAVAILABLE', path: p, reason: String(err && err.message ? err.message : err) };
    }
    try {
      fs.linkSync(cand, p);
      return { ok: true, path: p };
    } catch (err) {
      if (err.code === 'EEXIST') return { ok: false, code: 'EEXIST', path: p };
      return { ok: false, code: err.code || 'LOCK_UNAVAILABLE', path: p, reason: String(err && err.message ? err.message : err) };
    } finally {
      try { fs.unlinkSync(cand); } catch (ignored) { /* the link already carried the content */ }
    }
  },

  rename(from, to) {
    fs.renameSync(from, to);
    return to;
  },

  // link creates the target only if it does not exist, and never replaces it. That is the one
  // primitive a lock needs and rename does not provide.
  link(from, to) {
    fs.linkSync(from, to);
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

  // A cross-process lock: a file put in place with link, which either creates it or fails. The
  // content is the holder's token, so a lock left by a dead process can be told apart from a lock a
  // live one is working inside, and every check below is an exact string comparison rather than a
  // guess from a timestamp.
  //
  // Breaking an old lock is a rename to a unique name and then a comparison of what moved with what
  // was judged. If they differ, a live holder's lock was moved: it is put back with link, which
  // cannot replace a lock another process has taken in the meantime. If it cannot be put back, the
  // displaced holder's own guard fails closed and it does not write.
  withLock(lockPath, fn, opts) {
    const options = opts || {};
    const timeoutMs = Number.isFinite(options.timeoutMs) ? options.timeoutMs : 15000;
    const staleMs = Number.isFinite(options.staleMs) ? options.staleMs : 30000;
    // Test-only seam, same as the grants lock: called between the judgement and the break.
    const onBeforeBreak = typeof options.onBeforeBreak === 'function' ? options.onBeforeBreak : null;
    const startedAt = Date.now();
    const token = process.pid + '-' + Date.now() + '-' + Math.random().toString(16).slice(2);
    const readToken = () => {
      try { return fs.readFileSync(lockPath, 'utf8'); } catch (err) { return null; }
    };
    let attempts = 0;
    let held = false;
    while (!held) {
      // Checked on every pass, before anything can `continue`: a lock that keeps looking abandoned
      // and cannot be broken must end in a loud timeout, never in a loop that never returns.
      attempts += 1;
      if (attempts > 1 && Date.now() - startedAt > timeoutMs) {
        throw new Error('LOCK_TIMEOUT: could not take ' + lockPath + ' within ' + timeoutMs + 'ms after ' + attempts + ' attempts');
      }
      const attempt = this.createExclusive(lockPath, token);
      if (attempt.ok) {
        held = true;
        break;
      }
      if (attempt.code !== 'EEXIST') {
        throw new Error('LOCK_UNAVAILABLE: could not take ' + lockPath + ' (' + (attempt.reason || attempt.code) + ')');
      }
      // The token is read BEFORE the staleness judgement, and the break only removes the lock if the
      // bytes it moved are the bytes it judged. Reading it after the judgement let a lock that
      // another process took in between be mistaken for the stale one and deleted.
      const seenToken = readToken();
      const stamp = this.mtimeMs(lockPath);
      if (stamp !== null && Date.now() - stamp > staleMs) {
        const unique = lockPath + '.stale-' + process.pid + '-' + Date.now() + '-' + Math.random().toString(16).slice(2);
        if (onBeforeBreak) onBeforeBreak({ lockPath, seenToken });
        let moved = false;
        try {
          fs.renameSync(lockPath, unique);
          moved = true;
        } catch (err) {
          // Another process moved it first; the retry loop will find out what is there now.
        }
        if (moved) {
          let movedToken = null;
          try { movedToken = fs.readFileSync(unique, 'utf8'); } catch (err) { movedToken = null; }
          if (seenToken !== null && movedToken === seenToken) {
            try { fs.unlinkSync(unique); } catch (ignored) { /* already gone */ }
          } else {
            try { fs.linkSync(unique, lockPath); } catch (err) { /* the path is taken: leave it */ }
            try { fs.unlinkSync(unique); } catch (ignored) { /* already gone */ }
          }
        }
        continue;
      }
      sleepSync(2 + Math.floor(Math.random() * 6));
    }
    // The fence the critical section checks before it writes: the lock at the path is still the one
    // this call took, not one another process put there after breaking ours.
    const stillHeld = () => readToken() === token;
    try {
      return fn({ stillHeld, lockPath, token });
    } finally {
      try {
        if (stillHeld()) fs.unlinkSync(lockPath);
      } catch (ignored) { /* already gone */ }
    }
  },

  pid() { return process.pid; },
  sleepSync
};
