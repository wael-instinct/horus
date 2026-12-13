'use strict';
// The browser's way to send: a relay. A page cannot open a TCP socket, so it hands the composed
// message to a small server that does the SMTP itself. This file is the client half, and it is
// runtime-agnostic on purpose: the same fetch runs in a page and in Node.
//
// What the relay is asked to enforce, and what the client therefore has to send honestly:
//   - the exact bytes (the composed message, unchanged),
//   - the parameters that were approved, and their hash, so the relay can recompute it and refuse
//     a message that does not match what the caller says was approved.
// The client does not decide anything the relay trusts; it just does not lie about the payload.
function createRelayTransport(opts) {
  const options = opts || {};
  const url = String(options.url || '');
  const token = String(options.token || '');
  const transport = options.transport || ((target, init) => globalThis.fetch(target, init));
  const timeoutMs = options.timeoutMs || 20000;

  async function send(input) {
    const req = input || {};
    if (!url) throw new Error('RELAY_URL_MISSING: no relay is configured');
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
    let response;
    try {
      response = await transport(url.replace(/\/+$/, '') + '/mail', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-horus-token': token,
          'x-horus-approval': String(req.paramsHash || '')
        },
        body: JSON.stringify({
          from: req.from,
          to: req.to,
          subject: req.subject,
          body: req.body,
          raw: req.raw,
          paramsHash: req.paramsHash
        }),
        signal: controller ? controller.signal : undefined
      });
    } finally {
      if (timer) clearTimeout(timer);
    }
    let payload = null;
    try {
      payload = await response.json();
    } catch (err) {
      payload = null;
    }
    if (!response || !response.ok) {
      const reason = payload && payload.error ? payload.error : 'the relay refused the message (' + (response ? response.status : 'no response') + ')';
      throw new Error('RELAY_REFUSED: ' + reason);
    }
    if (!payload || payload.sent !== true) {
      throw new Error('RELAY_REFUSED: the relay did not confirm a delivery');
    }
    return { response: String(payload.response || 'relay accepted'), accepted: payload.accepted || [req.to] };
  }

  return { send, url, describe: () => ({ url }) };
}

module.exports = { createRelayTransport };
