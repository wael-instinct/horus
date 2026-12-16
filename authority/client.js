'use strict';
// The agent side of the seam: ask, wait, and refuse when the answer does not come.
//
// Every call has a deadline and every failure is a refusal at the caller. There is no path here
// that returns "probably fine": a timeout, a closed socket, a half-written frame and a frame that
// is not JSON all become AUTHORITY_UNAVAILABLE, and the caller decides what to do without an
// authority. What the caller must not do is go ahead anyway, which is why this module has no
// fallback of its own.
//
// A lost reply is retried once with the same id. The authority keeps the last 256 responses, so the
// retry returns the answer that was already paid for instead of spending a second approval.
const net = require('net');
const protocol = require('./protocol');

function unavailable(detail, cause) {
  const err = new Error('AUTHORITY_UNAVAILABLE: ' + detail);
  err.code = 'AUTHORITY_UNAVAILABLE';
  if (cause) err.cause = cause;
  return err;
}

function createAuthorityClient(opts) {
  const options = opts || {};
  if (!options.socketPath) throw new Error('createAuthorityClient: socketPath required');
  const socketPath = options.socketPath;
  const defaultDeadline = Number.isInteger(options.deadlineMs) ? options.deadlineMs : null;

  // One round trip, no retry. Resolves with the response frame, rejects on anything that is not a
  // complete, parseable response for this id.
  function once(message, deadlineMs) {
    return new Promise((resolve, reject) => {
      let settled = false;
      const reader = protocol.createFrameReader();
      const socket = net.createConnection(socketPath);
      const timer = setTimeout(() => {
        finish(unavailable('no answer within ' + deadlineMs + 'ms for ' + message.op));
      }, deadlineMs);
      // The timer must not hold the process open on its own; the socket does that.
      if (typeof timer.unref === 'function') timer.unref();

      function finish(err, value) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try { socket.destroy(); } catch (e) { /* already gone */ }
        if (err) reject(err); else resolve(value);
      }

      socket.on('connect', () => {
        try { socket.write(protocol.encodeFrame(message)); } catch (err) { finish(unavailable('the request could not be written', err)); }
      });
      socket.on('data', (chunk) => {
        let messages;
        try {
          messages = reader.push(chunk);
        } catch (err) {
          finish(unavailable('the reply was not a frame this client can read', err));
          return;
        }
        for (const reply of messages) {
          if (!reply || reply.id !== message.id) {
            finish(unavailable('the reply carried a different id'));
            return;
          }
          finish(null, reply);
          return;
        }
      });
      socket.on('error', (err) => {
        // ECONNREFUSED with the file present is a leftover socket from a process that is gone: the
        // authority removed nothing on the way out, or died. Named, so the caller can tell it from
        // a dead daemon or a bad path.
        const stale = err && (err.code === 'ECONNREFUSED' || err.code === 'ENOENT');
        finish(unavailable(stale
          ? 'nothing is listening at ' + socketPath + ' (' + err.code + '): the socket file is stale'
          : 'the socket failed (' + (err && err.code ? err.code : 'unknown') + ')', err));
      });
      socket.on('close', () => {
        // A close before a complete frame is a half-written reply, which is a failure and not an
        // empty answer.
        if (!settled) finish(unavailable('the connection closed with ' + reader.pending() + ' bytes of an unfinished frame'));
      });
    });
  }

  // A path that is not there yet, or is there with nothing behind it, is the state the authority is in
  // for a moment while it renames its freshly bound socket onto the real path - and for a moment while
  // another process is starting it. Neither is a dead authority, so a call waits for the path to settle
  // before it calls it stale. A genuinely stale socket still fails, one budget later, with the same
  // words it used to fail with immediately.
  const settleMs = Number(options.settleMs) > 0 ? Number(options.settleMs) : 1500;
  const settleStepMs = 25;
  function retriable(err) {
    const cause = err && err.cause;
    const code = cause && cause.code;
    return code === 'ENOENT' || code === 'ECONNREFUSED' || code === 'EAGAIN';
  }
  async function settle(err, startedAt) {
    if (!retriable(err)) return false;
    if (Date.now() - startedAt >= settleMs) return false;
    await new Promise((resolve) => setTimeout(resolve, settleStepMs));
    return true;
  }

  // One call: deadline, one retry on a transport failure, and the response or a refusal. A refusal
  // from the authority is returned, not thrown: the caller needs its code and its missing list.
  async function call(op, payload) {
    if (!protocol.OPS[op]) {
      const err = new Error('OP_UNKNOWN: ' + String(op) + ' is not an op the protocol carries');
      err.code = 'OP_UNKNOWN';
      throw err;
    }
    const deadlineMs = defaultDeadline || protocol.deadlineFor(op);
    const message = Object.assign({ id: protocol.makeId(), op }, payload || {});
    const startedAt = Date.now();
    let first = null;
    let attempts = 0;
    for (;;) {
      attempts += 1;
      try {
        return await once(message, deadlineMs);
      } catch (err) {
        if (!first) first = err;
        // While the path is settling, keep asking with the same id: the authority answers from its
        // replay cache if it saw an earlier attempt, so this cannot spend anything twice.
        if (await settle(err, startedAt)) continue;
        // One last try after the settle budget, which is what an ordinary single retry was.
        if (attempts === 1 && !retriable(err)) {
          try {
            return await once(message, deadlineMs);
          } catch (again) {
            const failure = unavailable(String(again && again.message ? again.message : again) + ' (after a retry with the same id)', first);
            failure.attempts = attempts + 1;
            throw failure;
          }
        }
        const failure = unavailable(String(err && err.message ? err.message : err), first);
        failure.attempts = attempts;
        throw failure;
      }
    }
  }

  // Convenience: the result, or a throw carrying the authority's code. For call sites that treat a
  // refusal as an exception, which is what the kernel did in-process.
  async function callOrThrow(op, payload) {
    const response = await call(op, payload);
    if (response && response.ok === true) return response.result;
    const err = new Error((response && response.code ? response.code : 'AUTHORITY_ERROR') + ': ' + String(response && response.message ? response.message : 'refused'));
    err.code = response && response.code ? response.code : 'AUTHORITY_ERROR';
    if (response && response.missing) err.missing = response.missing;
    throw err;
  }

  return { socketPath, call, callOrThrow };
}

module.exports = { createAuthorityClient };
