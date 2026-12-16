'use strict';
// The agent's view of the authority's chain. It lives in src/ because it imports nothing but the
// pure hash-chain check; the socket it talks through is handed in.
//
// Over the seam the chain is the authority's: it appends, it hashes, it holds the file. The agent
// keeps no second copy and writes no second file - it appends over the socket and reads over the
// socket. This adapter gives the pipeline and the gateway the same things they used from a local
// ledger (append, list, verify, allEvents), so a call site does not care which side the record is on.
//
// Every read is one `chain` request and nothing is cached across a verify: a cached chain would
// answer "valid" about events this process never saw.
const { verifyChain } = require('./ledger');

function createAuthorityLedger(opts) {
  const options = opts || {};
  if (!options.client) throw new Error('createAuthorityLedger: a client is required');

  async function append(event) {
    const row = await options.client.callOrThrow('append', { event: {
      type: event && event.type,
      taskId: event && event.taskId,
      actor: event && event.actor,
      data: event && event.data
    } });
    return { seq: row.seq, hash: row.hash, at: row.at, type: event && event.type };
  }

  async function allEvents() {
    const result = await options.client.callOrThrow('chain', { from: 0 });
    return result.events || [];
  }

  async function list() {
    return allEvents();
  }

  async function verify() {
    const result = await options.client.callOrThrow('chain', { from: 0 });
    const events = result.events || [];
    // The authority's verdict is the one that counts: it is the process holding the file and the
    // checkpoint. The local recomputation is the fallback for an authority that does not send one,
    // and the two agree on the hash chain by construction.
    const local = verifyChain(events);
    const verdict = Object.assign({}, local, result.verdict || {});
    return Object.assign({}, verdict, {
      length: events.length,
      head: events.length > 0 ? events[events.length - 1].hash : null
    });
  }

  return {
    kind: 'authority',
    // Verifying rows a caller already holds needs no authority: the hash chain is pure, and this is
    // the same function the authority runs over its own file.
    verifyChain: (rows) => verifyChain(rows),
    append,
    list,
    allEvents,
    verify,
    // The checkpoint file sits beside the chain, which the authority owns. Asking is the only way
    // the agent can have one without a second writer in the authority's state directory.
    checkpoint: () => options.client.callOrThrow('checkpoint', {}).then((reply) => reply.checkpoint),
    // Archiving the journal, starting a new chain and naming the head it continues from is one
    // operation on the authority. The agent asks for the clear; it does not rotate anything itself.
    clearState: (input) => options.client.callOrThrow('clear-state', input || {}),
    // A synchronous length is not available over a socket. This getter exists so a call site that
    // still reads it fails loudly here instead of silently reading zero.
    get length() {
      throw new Error('LEDGER_ASYNC: the chain is on the authority; use await ledger.verify() or await ledger.list()');
    }
  };
}

module.exports = { createAuthorityLedger };
