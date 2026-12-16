'use strict';
// Every temporary workspace a test makes, in one place, so it can be removed again.
//
// The suite used to leave each one behind: 9,775 horus-* directories accumulated in /tmp until the
// filesystem refused another mkdir (EMLINK) and the whole run failed for a reason that had nothing
// to do with the code. A test that fails must still clean up, so the removal is registered on
// process exit, which runs after a failed assertion and after an uncaught throw as well.
const fs = require('fs');
const os = require('os');
const path = require('path');

const made = [];
let registered = false;

function removeAll() {
  while (made.length > 0) {
    const dir = made.pop();
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (err) { /* best effort on the way out */ }
  }
}

function register() {
  if (registered) return;
  registered = true;
  process.on('exit', removeAll);
}

// tempWorkspace('tag') -> /tmp/<prefix>-<tag>-<random>, created and remembered.
function tempWorkspace(tag, prefix) {
  register();
  const name = (prefix || 'horus-test') + (tag ? '-' + tag : '') + '-' + require('../src/crypto-port').randomHex(4);
  const dir = path.join(os.tmpdir(), name);
  fs.mkdirSync(dir, { recursive: true });
  made.push(dir);
  return dir;
}

module.exports = { tempWorkspace, removeAll, made };
