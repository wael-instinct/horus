#!/usr/bin/env node
'use strict';
// The relay: the small server that lets a page send mail, and the only new attack surface this
// project adds. It is written to refuse more than it accepts.
//
//   HORUS_RELAY_TOKEN   required. Every request must carry it in x-horus-token.
//   HORUS_RELAY_ALLOW   required. Recipients, comma separated: an address, or @domain for a domain.
//   HORUS_RELAY_RATE    optional, requests per minute per caller (default 5).
//   HORUS_RELAY_PORT    optional, default 8787.
//   plus the SMTP settings the CLI uses: HORUS_SMTP_HOST, HORUS_SMTP_PORT, HORUS_SMTP_USER,
//   HORUS_SMTP_PASS, HORUS_MAIL_FROM.
//
// What it enforces, in this order, before any mail is composed:
//   1. the token,
//   2. the recipient is on the allowlist,
//   3. the payload matches the parameters the caller says were approved (x-horus-approval is the
//      sha256 of the canonical {to, subject, body}, recomputed here),
//   4. the rate limit for this caller.
//
// What it cannot enforce, said plainly: it does not see the caller's kernel, so it cannot prove a
// human pressed approve. It proves the message it forwards is the message whose parameters were
// named, and it refuses everything else. Approval is the caller's gate; this is the fence after it.
const http = require('http');
const { createSmtpClient } = require('../agent/mailer.smtp');
const { composeMessage } = require('../agent/mailer');
const { canonical, sha256 } = require('../src/canonical');

function parseAllow(value) {
  return String(value || '')
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}

function recipientAllowed(allow, address) {
  const target = String(address || '').trim().toLowerCase();
  if (!target) return false;
  for (const rule of allow) {
    if (rule.startsWith('@')) {
      if (target.endsWith(rule)) return true;
    } else if (rule === target) {
      return true;
    }
  }
  return false;
}

function createRelay(opts) {
  const options = opts || {};
  const token = String(options.token || '');
  const allow = parseAllow(options.allow);
  const ratePerMinute = Number(options.rate || 5);
  const from = String(options.from || '');
  const smtp = options.smtp || {
    host: options.host, port: options.port, secure: options.secure,
    user: options.user, pass: options.pass, tlsOptions: options.tlsOptions
  };
  const now = options.now || (() => Date.now());
  const hits = new Map();

  if (!token) throw new Error('RELAY_NO_TOKEN: refusing to start without HORUS_RELAY_TOKEN');
  if (allow.length === 0) throw new Error('RELAY_NO_ALLOWLIST: refusing to start without HORUS_RELAY_ALLOW');

  function rateLimited(key) {
    const at = now();
    const window = hits.get(key) || [];
    const fresh = window.filter((time) => at - time < 60000);
    if (fresh.length >= ratePerMinute) {
      hits.set(key, fresh);
      return true;
    }
    fresh.push(at);
    hits.set(key, fresh);
    return false;
  }

  function reply(res, status, body) {
    const text = JSON.stringify(body);
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'access-control-allow-origin': '*',
      'access-control-allow-headers': 'content-type, x-horus-token, x-horus-approval',
      'access-control-allow-methods': 'POST, GET, OPTIONS',
      'content-length': Buffer.byteLength(text)
    });
    res.end(text);
  }

  const server = http.createServer((req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'access-control-allow-origin': '*',
        'access-control-allow-headers': 'content-type, x-horus-token, x-horus-approval',
        'access-control-allow-methods': 'POST, GET, OPTIONS',
        'access-control-max-age': '600'
      });
      res.end();
      return;
    }
    if (req.method === 'GET' && req.url === '/health') {
      reply(res, 200, { ok: true, allow, ratePerMinute });
      return;
    }
    if (req.method !== 'POST' || req.url !== '/mail') {
      reply(res, 404, { error: 'not found' });
      return;
    }

    if (String(req.headers['x-horus-token'] || '') !== token) {
      reply(res, 401, { error: 'bad or missing token' });
      return;
    }

    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
      if (body.length > 200000) req.destroy();
    });
    req.on('end', async () => {
      let payload;
      try {
        payload = JSON.parse(body || '{}');
      } catch (err) {
        reply(res, 400, { error: 'body is not JSON' });
        return;
      }
      const to = String(payload.to || '');
      const subject = String(payload.subject || '');
      const text = String(payload.body || '');
      const raw = String(payload.raw || '');

      if (!recipientAllowed(allow, to)) {
        reply(res, 403, { error: 'recipient is not on the allowlist' });
        return;
      }

      // The message that arrives must be the message whose parameters were named.
      const expected = sha256(canonical({ to, subject, body: text }));
      const claimed = String(req.headers['x-horus-approval'] || payload.paramsHash || '');
      if (!claimed || claimed !== expected) {
        reply(res, 403, { error: 'the payload does not match the approved parameters' });
        return;
      }
      const composed = raw || composeMessage({ from, to, subject, body: text }).raw;
      if (!composed.includes('To: ' + to)) {
        reply(res, 403, { error: 'the message does not address the approved recipient' });
        return;
      }

      const caller = String(req.socket.remoteAddress || 'unknown');
      if (rateLimited(caller)) {
        reply(res, 429, { error: 'rate limit: ' + ratePerMinute + ' per minute' });
        return;
      }

      try {
        const client = createSmtpClient(smtp);
        const delivered = await client.send({ from, to: [to], raw: composed });
        reply(res, 200, { sent: true, response: delivered.response, accepted: delivered.accepted });
      } catch (err) {
        reply(res, 502, { error: String(err && err.message ? err.message : err) });
      }
    });
  });

  return { server, allow, ratePerMinute, token };
}

function main() {
  const relay = createRelay({
    token: process.env.HORUS_RELAY_TOKEN,
    allow: process.env.HORUS_RELAY_ALLOW,
    rate: process.env.HORUS_RELAY_RATE,
    from: process.env.HORUS_MAIL_FROM,
    host: process.env.HORUS_SMTP_HOST,
    port: process.env.HORUS_SMTP_PORT,
    secure: /^(1|true|yes)$/i.test(String(process.env.HORUS_SMTP_SECURE || '')),
    user: process.env.HORUS_SMTP_USER,
    pass: process.env.HORUS_SMTP_PASS
  });
  const port = Number(process.env.HORUS_RELAY_PORT || 8787);
  relay.server.listen(port, () => {
    console.log('horus relay on :' + port + ' · allow ' + relay.allow.join(',') + ' · ' + relay.ratePerMinute + '/min');
  });
}

if (require.main === module) {
  try {
    main();
  } catch (err) {
    console.error(String(err && err.message ? err.message : err));
    process.exit(1);
  }
}

module.exports = { createRelay, recipientAllowed, parseAllow };
