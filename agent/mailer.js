'use strict';
// The mail seam. This file composes a real RFC 5322 message and decides which transport carries
// it; it touches no socket itself, so it stays runtime-agnostic and a browser build swaps the
// factory line at the bottom of send() for a fetch-based relay.
//
// Two transports:
//   smtp - a real message handed to a real SMTP server. Configured from the environment:
//            HORUS_SMTP_HOST      the server, e.g. smtp.example.com. Unset means no sending.
//            HORUS_SMTP_PORT      587 by default, 465 when HORUS_SMTP_SECURE is on
//            HORUS_SMTP_SECURE    1/true for implicit TLS on connect (port 465 style)
//            HORUS_SMTP_USER      the login
//            HORUS_SMTP_PASS      the password. Never logged, never in a result, never in the ledger.
//            HORUS_MAIL_FROM      the From address (defaults to the login)
//            HORUS_MAIL_FROM_NAME a display name, optional
//   file - the offline fallback the tools fall back to when no server is configured: the message
//          is written to outbox/ and the result says sent:false. It is not a send and does not
//          pretend to be one.
const { base64, wrap, isAscii } = require('./text');

// A header value cannot contain a newline (that is header injection), and non-ASCII text has to be
// encoded as an RFC 2047 word or every Arabic subject arrives as mojibake.
function headerValue(value) {
  const text = String(value === undefined || value === null ? '' : value).replace(/[\r\n]+/g, ' ').trim();
  return isAscii(text) ? text : '=?UTF-8?B?' + base64(text) + '?=';
}

function normalizeCrlf(text) {
  return String(text === undefined || text === null ? '' : text)
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/\n/g, '\r\n');
}

function addressDomain(address) {
  const text = String(address || '');
  const at = text.lastIndexOf('@');
  const domain = at >= 0 ? text.slice(at + 1).replace(/[^A-Za-z0-9.-]/g, '') : '';
  return domain || 'horus.local';
}

// The exact bytes that go on the wire. Exported because a test should assert the message itself,
// not a description of it.
function composeMessage(input) {
  const msg = input || {};
  const to = String(msg.to || '');
  const from = String(msg.from || '');
  if (!to) throw new Error('MAIL_NO_RECIPIENT: a message needs a To address');
  if (!from) throw new Error('MAIL_NO_SENDER: a message needs a From address');
  const messageId = String(msg.messageId || 'msg-' + Date.now().toString(16));
  const subject = String(msg.subject === undefined || msg.subject === null ? '' : msg.subject);
  const body = String(msg.body === undefined || msg.body === null ? '' : msg.body);
  const date = msg.date instanceof Date ? msg.date : new Date(msg.date || Date.now());
  const fromHeader = msg.fromName
    ? '"' + String(msg.fromName).replace(/["\r\n]/g, '') + '" <' + from + '>'
    : from;
  const ascii = isAscii(body) && /^[\x00-\x7F]*$/.test(subject);
  const headers = [
    'From: ' + fromHeader,
    'To: ' + to,
    'Subject: ' + headerValue(subject),
    'Date: ' + date.toUTCString(),
    'Message-ID: <' + messageId.replace(/[<>\r\n]/g, '') + '@' + addressDomain(from) + '>',
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: ' + (ascii ? '7bit' : 'base64')
  ];
  const encodedBody = ascii ? normalizeCrlf(body) : wrap(base64(body), 76);
  return {
    messageId,
    raw: headers.join('\r\n') + '\r\n\r\n' + encodedBody + '\r\n',
    subjectHeader: headerValue(subject),
    encoding: ascii ? '7bit' : 'base64'
  };
}

function truthy(value) {
  return /^(1|true|yes|on)$/i.test(String(value === undefined || value === null ? '' : value).trim());
}

function createMailer(opts) {
  const options = opts || {};
  const env = options.env || {};
  const secure = options.secure !== undefined ? Boolean(options.secure) : truthy(env.HORUS_SMTP_SECURE);
  const host = String(options.host !== undefined ? options.host : (env.HORUS_SMTP_HOST || ''));
  const port = Number(options.port || env.HORUS_SMTP_PORT || (secure ? 465 : 587));
  const user = String(options.user !== undefined ? options.user : (env.HORUS_SMTP_USER || ''));
  const pass = String(options.pass !== undefined ? options.pass : (env.HORUS_SMTP_PASS || ''));
  const from = String(options.from || env.HORUS_MAIL_FROM || user || '');
  const fromName = String(options.fromName || env.HORUS_MAIL_FROM_NAME || '');
  const timeoutMs = Number(options.timeoutMs || env.HORUS_SMTP_TIMEOUT_MS || 20000);
  const tlsOptions = options.tlsOptions || {};
  // A relay is the browser's transport: the page composes the message and a small server does the
  // SMTP. It is off unless a URL is configured.
  const relayUrl = String(options.relayUrl || env.HORUS_MAIL_RELAY || '');
  const relayToken = String(options.relayToken || env.HORUS_MAIL_RELAY_TOKEN || '');
  // The transport is decided here, once: 'file' forces the offline fallback even when a server is
  // configured, which is what --mail file is for.
  const forced = options.transport === 'file' ? 'file' : (options.transport === 'smtp' ? 'smtp' : 'auto');
  const smtpFactory = options.smtpFactory || ((config) => require('./mailer.smtp').createSmtpClient(config));

  function configured() {
    if (forced === 'file') return false;
    if (relayUrl) return true;
    return Boolean(host && from);
  }

  // What a person may read: the server and the login name, never the password.
  function describe() {
    if (!configured()) return { transport: 'file', reason: forced === 'file' ? 'forced by --mail file' : 'no HORUS_SMTP_HOST' };
    if (relayUrl) return { transport: 'relay', url: relayUrl, auth: Boolean(relayToken), from };
    return { transport: 'smtp', host, port, secure, auth: Boolean(user), from };
  }

  async function send(input) {
    const req = input || {};
    if (!configured()) throw new Error('MAIL_NOT_CONFIGURED: set HORUS_SMTP_HOST and HORUS_MAIL_FROM to send for real');
    const messageId = req.messageId || ('msg-' + Date.now().toString(16));
    const composed = composeMessage({
      from,
      fromName: fromName || undefined,
      to: req.to,
      subject: req.subject,
      body: req.body,
      messageId,
      date: req.date
    });
    if (relayUrl) {
      const relay = require('./mailer.relay').createRelayTransport({ url: relayUrl, token: relayToken });
      const delivered = await relay.send({
        from,
        to: req.to,
        subject: req.subject,
        body: req.body,
        raw: composed.raw,
        paramsHash: req.paramsHash
      });
      return {
        sent: true,
        transport: 'relay',
        server: relayUrl,
        messageId,
        response: delivered.response,
        accepted: delivered.accepted || [req.to],
        transcript: [],
        raw: composed.raw,
        encoding: composed.encoding
      };
    }
    const client = smtpFactory({ host, port, secure, user, pass, timeoutMs, tlsOptions });
    const delivered = await client.send({ from, to: [from === req.to ? req.to : req.to], raw: composed.raw });
    return {
      sent: true,
      transport: 'smtp',
      server: host + ':' + port,
      messageId,
      response: delivered.response,
      accepted: delivered.accepted || [req.to],
      transcript: delivered.transcript || [],
      raw: composed.raw,
      encoding: composed.encoding
    };
  }

  return { configured, describe, send, composeMessage, from, fromName, host, port, secure };
}

module.exports = { createMailer, composeMessage, headerValue };
