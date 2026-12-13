'use strict';
// The approval channel. The gate is not a message the agent sends itself: it is a question printed
// in the terminal, and the answer comes back from the person at the keyboard.
//
// Two implementations, one interface ({ ask(view) -> Promise<boolean> }):
//   terminal - readline on stdin/stdout, used by the CLI.
//   scripted - a fixed list of answers, used by the tests so the whole flow can run unattended
//              in a test file without a person.
// A browser build would add a third: a dialog, or a phone approval.
const readline = require('readline');

const YES = new Set(['y', 'yes', 'نعم', 'ايوه', 'أيوه', 'ايوة', 'اه', 'آه']);

function createTerminalApproval(opts) {
  const options = opts || {};
  const input = options.input || process.stdin;
  const output = options.output || process.stdout;
  let rl = null;
  let pending = null;

  function ensureInterface() {
    if (rl) return rl;
    rl = readline.createInterface({ input, output, terminal: false });
    rl.on('close', () => {
      // Input ended without an answer. That is not a yes.
      if (pending) {
        const resolve = pending;
        pending = null;
        resolve('');
      }
      rl = null;
    });
    return rl;
  }

  function askLine(prompt) {
    const iface = ensureInterface();
    return new Promise((resolve) => {
      pending = resolve;
      iface.question(prompt, (answer) => {
        pending = null;
        resolve(answer);
      });
    });
  }

  async function ask(view) {
    // The block above the question is printed by the agent; this channel only asks.
    // The agent prints the question line itself, so this channel asks with an empty prompt.
    const raw = String(await askLine(''));
    // A pipe does not echo what it was fed, and a transcript without the answer is unreadable.
    if (input && !input.isTTY) output.write(raw + '\n');
    const answer = raw.trim().toLowerCase();
    return YES.has(answer);
  }

  function close() {
    if (rl) {
      rl.close();
      rl = null;
    }
  }

  return { kind: 'terminal', ask, close };
}

function createScriptedApproval(opts) {
  const options = opts || {};
  const answers = (options.answers || []).slice();
  const seen = [];
  async function ask(view) {
    seen.push(view);
    const next = answers.length > 0 ? answers.shift() : 'n';
    const yes = next === true || (typeof next === 'string' && YES.has(next.trim().toLowerCase()));
    return yes;
  }
  function close() {}
  return { kind: 'scripted', ask, close, seen };
}

module.exports = { createTerminalApproval, createScriptedApproval, YES };
