'use strict';
// The storage seam for the agent layer. Tools, the approval queue and the ledger export all go
// through this file, and this file binds a runtime. A browser build replaces the one require
// below with an implementation over memory or IndexedDB; nothing else in agent/ changes.
//
// Contract: sep, resolve, dirname, basename, isAbsolute, relative, cwd, exists, readText,
// writeText, mkdirp, remove, list, realpath, lstat, asset (a file that ships with the program, not
// the workspace), plus the four primitives persistence needs: writeTextAtomic,
// appendLine, withLock and sleepSync (and mtimeMs, size and pid beside them). The path helpers are
// pure string work; only the I/O methods touch storage.
const implementation = require('./storage.node');

module.exports = implementation;
