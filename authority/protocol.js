'use strict';
// The wire between the agent process and the authority process.
//
// One frame is a 4-byte big-endian length followed by that many bytes of UTF-8 JSON. One request per
// frame, one response per frame, and both carry the same `id`. A frame longer than MAX_FRAME is
// refused and the connection is closed: nothing this protocol carries is that large, and a length
// field nobody bounds is how a peer turns a socket into an out-of-memory crash.
//
// Nothing here knows what an op means. It knows the ops that exist, the deadline each one gets, and
// how to turn bytes into messages without losing or inventing a boundary.
// The core's crypto port, not node's crypto: this file is a runtime layer, and the one place a
// runtime binds a primitive is src/crypto-port.js.
const port = require('../src/crypto-port');

const MAX_FRAME = 1024 * 1024;
const HEADER = 4;

// The op list is closed. An op that is not here is refused, not ignored: a server that quietly
// ignores what it does not understand is a server whose silence looks like success.
const OPS = Object.freeze({
  assess: { deadlineMs: 2000 },
  authorize: { deadlineMs: 5000 },
  // Not in the design's table, and the gap showed up the first time a real plan was authorized
  // across the seam: an R2+ step needs an approval record, and only the kernel may write one. With
  // the kernel out of the process there is no other way to record the human's answer, so the gate
  // asks for it here. Both can block on a person, so both get the long deadline.
  approve: { deadlineMs: 5000 },
  reject: { deadlineMs: 5000 },
  permit: { deadlineMs: 2000 },
  append: { deadlineMs: 2000 },
  chain: { deadlineMs: 2000 },
  state: { deadlineMs: 2000 },
  revoke: { deadlineMs: 5000 },
  approvals: { deadlineMs: 2000 },
  // The rest of the surface a call site needs. Every one of these is a read or a decision the
  // kernel already made; they are separate ops because the agent's question is what crosses, not
  // the object that answers it.
  revoked: { deadlineMs: 2000 },
  'agent-state': { deadlineMs: 2000 },
  'recheck-approval': { deadlineMs: 2000 },
  'grant-standing': { deadlineMs: 5000 },
  'revoke-standing': { deadlineMs: 5000 },
  'standing-grants': { deadlineMs: 2000 },
  'standing-coverage': { deadlineMs: 2000 },
  'set-agent-state': { deadlineMs: 5000 },
  attest: { deadlineMs: 2000 },
  capsule: { deadlineMs: 2000 },
  // The checkpoint is a fact about the chain the authority owns: it records how far the chain had
  // got, in a file next to it. The agent cannot write that file and must not pretend to, so it asks.
  checkpoint: { deadlineMs: 2000 },
  // Clearing the record archives the journal, starts a new chain and names the head it continues
  // from. All three belong to whoever holds the chain, and they are one op because they are one
  // decision: an agent that could ask for any of them alone could leave the authority believing in
  // a chain the file no longer holds.
  'clear-state': { deadlineMs: 5000 },
  review: { deadlineMs: 5000 },
  scan: { deadlineMs: 5000 },
  'kill-switch': { deadlineMs: 5000 },
  'release-agent': { deadlineMs: 5000 },
  // Nothing but a round trip. It exists so a caller can tell "the authority is up" from "the
  // authority is up and busy", and so the tests have an op with no side effect.
  ping: { deadlineMs: 2000 }
});

function opNames() {
  return Object.keys(OPS);
}

function deadlineFor(op) {
  const entry = OPS[op];
  return entry ? entry.deadlineMs : 2000;
}

function makeId() {
  return port.randomHex(16);
}

function encodeFrame(message) {
  const body = Buffer.from(JSON.stringify(message), 'utf8');
  if (body.length > MAX_FRAME) {
    const err = new Error('FRAME_TOO_LARGE: ' + body.length + ' bytes, limit ' + MAX_FRAME);
    err.code = 'FRAME_TOO_LARGE';
    throw err;
  }
  const header = Buffer.alloc(HEADER);
  header.writeUInt32BE(body.length, 0);
  return Buffer.concat([header, body]);
}

// Incremental reader. push() takes whatever the socket gave and returns the messages that are
// complete; a partial frame stays buffered. A frame that declares more than MAX_FRAME throws,
// because there is no recovery from a length that cannot be honoured.
function createFrameReader() {
  let buffer = Buffer.alloc(0);
  return {
    push(chunk) {
      buffer = buffer.length === 0 ? Buffer.from(chunk) : Buffer.concat([buffer, chunk]);
      const messages = [];
      for (;;) {
        if (buffer.length < HEADER) break;
        const length = buffer.readUInt32BE(0);
        if (length > MAX_FRAME) {
          const err = new Error('FRAME_TOO_LARGE: a frame declared ' + length + ' bytes, limit ' + MAX_FRAME);
          err.code = 'FRAME_TOO_LARGE';
          throw err;
        }
        if (buffer.length < HEADER + length) break;
        const body = buffer.slice(HEADER, HEADER + length);
        buffer = buffer.slice(HEADER + length);
        let parsed;
        try {
          parsed = JSON.parse(body.toString('utf8'));
        } catch (err) {
          const bad = new Error('FRAME_NOT_JSON: ' + String(err && err.message));
          bad.code = 'FRAME_NOT_JSON';
          throw bad;
        }
        messages.push(parsed);
      }
      return messages;
    },
    // Bytes still waiting for the rest of their frame. A caller that sees this at close time is
    // looking at a half-written reply, which is a failure and not an empty answer.
    pending() {
      return buffer.length;
    }
  };
}

module.exports = { MAX_FRAME, OPS, opNames, deadlineFor, makeId, encodeFrame, createFrameReader };
