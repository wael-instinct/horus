'use strict';
// The signer a child process uses when the person is at the page instead of the terminal.
//
// The child holds no passphrase and can open no key: it asks the server that started it for a
// statement, and the server signs only through the run guard, which is bound to this task id, the
// stage the run is on, and the exact steps the person was shown. The child waits at that ask the way
// a terminal waits at a prompt; if no person answers inside the deadline it fails closed, because a
// run that quietly proceeds without a signature is the thing this whole seam exists to prevent.
//
// The token it carries is not the page's token. It is minted at spawn for this one run, it is held
// only by this child, and the statement route is the only route that accepts it.

function createRemoteSigner(opts) {
  const options = opts || {};
  if (!options.url) throw new Error('REMOTE_SIGNER_NO_URL: a remote signer needs the server that will sign');
  if (!options.token) throw new Error('REMOTE_SIGNER_NO_TOKEN: a remote signer needs its run token');
  const runId = options.runId || null;
  const deadlineMs = Number(options.deadlineMs) > 0 ? Number(options.deadlineMs) : 10 * 60 * 1000;
  const pollMs = Number(options.pollMs) > 0 ? Number(options.pollMs) : 500;
  const sleep = options.sleep || ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  const now = options.now || (() => Date.now());
  const started = now();

  function post(path, body) {
    const http = require('http');
    return new Promise((resolve, reject) => {
      const text = JSON.stringify(body || {});
      const url = new URL(path, options.url);
      const req = http.request({
        host: url.hostname,
        port: url.port,
        path: url.pathname,
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(text),
          // The run token, never the page token: this header is the only thing that says which run
          // is asking, and the server resolves the task id from it rather than from the body.
          'x-horus-run-token': options.token
        }
      }, (res) => {
        let raw = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => { raw += chunk; });
        res.on('end', () => {
          let json = null;
          try { json = JSON.parse(raw); } catch (err) { json = null; }
          resolve({ status: res.statusCode, json, raw });
        });
      });
      req.on('error', reject);
      req.write(text);
      req.end();
    });
  }

  // fields are the agent's own: the operation, the task, the agent, the steps or the single step.
  return async function remoteSigner(fields) {
    const ask = fields || {};
    let stage = ask.stage;
    for (;;) {
      if (now() - started > deadlineMs) {
        const err = new Error('HUMAN_SIGNATURE_REQUIRED: nobody approved stage ' + (stage || '?') + ' before the deadline');
        err.code = 'HUMAN_SIGNATURE_REQUIRED';
        throw err;
      }
      const reply = await post('/api/run/statement', {
        operation: ask.operation || 'authorize',
        agentId: ask.agentId,
        // The run this child belongs to, which is the identity the server binds a signature to. The
        // task id below is the stage's own: one run can plan more than one task, and the person's
        // approval is for the run, not for the name the stage happened to get.
        runId: runId,
        // Sent so a child cannot be talked into asking for another run's statements. The server
        // checks it against the task id its token is bound to and refuses a mismatch.
        taskId: ask.taskId,
        stage,
        steps: ask.steps,
        action: ask.action,
        riskLevel: ask.riskLevel,
        params: ask.params,
        subjectId: ask.subjectId,
        subject: ask.subject,
        capability: ask.capability || null,
        policyVersion: ask.policyVersion
      });
      const body = reply.json || {};
      if (reply.status === 200 && body.statement && body.signature) {
        return { statement: body.statement, signature: body.signature };
      }
      if (reply.status === 202) {
        // The server has shown this stage's plan to the person and is waiting for them. The stage
        // it names is the one the answer will be for, so a child that was planning a different
        // stage cannot take the answer.
        stage = body.stage;
        await sleep(pollMs);
        continue;
      }
      const err = new Error(String(body.error || ('the statement was refused with status ' + reply.status)));
      err.code = String(body.error || 'STATEMENT_REFUSED').split(':')[0];
      err.status = reply.status;
      throw err;
    }
  };
}

module.exports = { createRemoteSigner };
