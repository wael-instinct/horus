'use strict';
// The Node side of the mail seam: a small SMTP client written on net and tls.
//
// This is the only file in the agent layer that opens a socket by hand. A browser build replaces
// it with a fetch call to a relay that speaks the same shape, which is why the caller only ever
// sees { response, accepted, transcript } back.
//
// The conversation is the real one, in order: greeting, EHLO, STARTTLS when offered, EHLO again,
// AUTH when a login is configured, MAIL FROM, RCPT TO, DATA, QUIT. A refusal at any step throws
// with the server's own code and text, because a mail that was not accepted must never be reported
// as sent.
//
// The password never leaves this file: it is not logged, not put in the transcript, and not in the
// object the caller gets back.
const net = require('net');
const tls = require('tls');
const { base64 } = require('./text');

const CRLF = '\r\n';

// A dot at the start of a line would end the DATA block early; SMTP wants it doubled.
function dotStuff(text) {
  const normalized = String(text || '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(/\n/g, CRLF);
  const stuffed = normalized.replace(/^\./gm, '..');
  return stuffed.endsWith(CRLF) ? stuffed : stuffed + CRLF;
}

function redact(line) {
  if (/^AUTH\s+PLAIN\s+/i.test(line)) return 'AUTH PLAIN <redacted>';
  if (/^AUTH\s+LOGIN\s+/i.test(line)) return 'AUTH LOGIN <redacted>';
  return line;
}

function createSmtpClient(opts) {
  const config = opts || {};
  const host = config.host;
  const port = Number(config.port || 587);
  const secure = Boolean(config.secure);
  const timeoutMs = Number(config.timeoutMs || 20000);
  const tlsOptions = config.tlsOptions || {};
  const user = String(config.user || '');
  const pass = String(config.pass || '');
  // SNI takes a hostname, not an address; a numeric host would make Node warn and ignore it.
  const servername = net.isIP(String(host || '')) ? undefined : host;

  function connectSocket() {
    return new Promise((resolve, reject) => {
      let settled = false;
      const done = (socket) => {
        if (settled) return;
        settled = true;
        resolve(socket);
      };
      const fail = (err) => {
        if (settled) return;
        settled = true;
        reject(new Error('SMTP_CONNECT_FAILED: ' + (err && (err.code || err.message) ? (err.code || err.message) : 'unknown')));
      };
      const socket = secure
        ? tls.connect(Object.assign({}, tlsOptions, { host, port, servername }), () => done(socket))
        : net.connect({ host, port }, () => done(socket));
      socket.setTimeout(timeoutMs, () => {
        socket.destroy();
        fail(new Error('SMTP_TIMEOUT'));
      });
      socket.once('error', fail);
      socket.once('close', () => fail(new Error('SMTP_CLOSED_BEFORE_GREETING')));
    });
  }

  // A line reader that understands an SMTP reply: either one "250 text" line, or a block of
  // "250-first", "250-second", "250 last".
  function attachReader(socket) {
    let buffer = '';
    let pending = null;
    let failure = null;
    let closed = false;

    function takeReply() {
      let index = 0;
      const lines = [];
      for (;;) {
        const nl = buffer.indexOf('\n', index);
        if (nl < 0) return null;
        const line = buffer.slice(index, nl).replace(/\r$/, '');
        lines.push(line);
        index = nl + 1;
        if (/^\d{3} /.test(line)) break;
        if (!/^\d{3}-/.test(line) && lines.length === 1) {
          // Not a reply at all (a banner from something that is not an SMTP server).
          buffer = buffer.slice(index);
          return { code: 0, lines, text: line };
        }
      }
      buffer = buffer.slice(index);
      const last = lines[lines.length - 1];
      return { code: Number(last.slice(0, 3)), lines, text: last.slice(4) };
    }

    function pump() {
      if (!pending) return;
      const reply = takeReply();
      if (reply) {
        const waiter = pending;
        pending = null;
        waiter.resolve(reply);
      } else if (failure) {
        const waiter = pending;
        pending = null;
        waiter.reject(failure);
      }
    }

    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      pump();
    });
    socket.on('error', (err) => {
      failure = new Error('SMTP_SOCKET_ERROR: ' + (err && (err.code || err.message) ? (err.code || err.message) : 'unknown'));
      pump();
    });
    socket.on('close', () => {
      closed = true;
      if (!failure) failure = new Error('SMTP_CLOSED: the server closed the connection');
      pump();
    });

    return {
      detach() {
        socket.removeAllListeners('data');
        socket.removeAllListeners('error');
        socket.removeAllListeners('close');
      },
      read() {
        return new Promise((resolve, reject) => {
          pending = { resolve, reject };
          if (failure) {
            pending = null;
            reject(failure);
            return;
          }
          pump();
        });
      },
      get closed() { return closed; }
    };
  }

  async function send(input) {
    const req = input || {};
    const from = String(req.from || '');
    const recipients = (Array.isArray(req.to) ? req.to : [req.to]).filter(Boolean).map(String);
    const raw = String(req.raw || '');
    if (!from) throw new Error('SMTP_NO_SENDER: a message needs a From address');
    if (recipients.length === 0) throw new Error('SMTP_NO_RECIPIENT: a message needs a To address');
    if (!raw) throw new Error('SMTP_EMPTY_MESSAGE: nothing to send');

    let socket = await connectSocket();
    let reader = attachReader(socket);
    const transcript = [];

    function record(line, reply) {
      transcript.push({ command: redact(line), reply: reply.code + ' ' + reply.text });
    }

    async function command(line, stage, okCodes) {
      socket.write(line + CRLF);
      const reply = await reader.read();
      record(line, reply);
      if (!okCodes.includes(reply.code)) {
        throw new Error('SMTP_' + stage + ': ' + reply.code + ' ' + reply.text);
      }
      return reply;
    }

    try {
      const greeting = await reader.read();
      transcript.push({ command: '(connect)', reply: greeting.code + ' ' + greeting.text });
      if (greeting.code !== 220) throw new Error('SMTP_GREETING: ' + greeting.code + ' ' + greeting.text);

      const helloName = 'horus.local';
      let ehlo = await command('EHLO ' + helloName, 'EHLO', [250]);
      let capabilities = ehlo.lines.map((line) => line.slice(4).toUpperCase());

      let secured = secure;
      if (!secure && capabilities.some((line) => line.startsWith('STARTTLS'))) {
        await command('STARTTLS', 'STARTTLS', [220]);
        reader.detach();
        socket = await upgrade(socket);
        reader = attachReader(socket);
        secured = true;
        ehlo = await command('EHLO ' + helloName, 'EHLO_TLS', [250]);
        capabilities = ehlo.lines.map((line) => line.slice(4).toUpperCase());
      }
      // A connection that is still plaintext does not get the password and does not get the message.
      // The server either offered STARTTLS and it worked, or this client is configured for implicit
      // TLS; anything else is a downgrade, and carrying on would put the credentials on the wire in
      // the clear for anyone on the path to read.
      if (!secured) {
        throw new Error('SMTP_TLS_REQUIRED: the server did not offer STARTTLS on a plaintext connection, so this client will not send the login or the message over it');
      }

      if (user) {
        const authLine = capabilities.find((line) => line.startsWith('AUTH')) || '';
        const mechanisms = authLine.split(/\s+/).slice(1);
        if (mechanisms.includes('PLAIN') || mechanisms.length === 0) {
          await command('AUTH PLAIN ' + base64Credentials(user, pass), 'AUTH', [235]);
        } else if (mechanisms.includes('LOGIN')) {
          await command('AUTH LOGIN', 'AUTH_LOGIN', [334]);
          await command(toBase64(user), 'AUTH_USER', [334]);
          await command(toBase64(pass), 'AUTH_PASS', [235]);
        } else {
          throw new Error('SMTP_AUTH_UNSUPPORTED: the server offers ' + mechanisms.join(',') + ' and this client speaks PLAIN and LOGIN');
        }
      }

      await command('MAIL FROM:<' + from + '>', 'MAIL_FROM', [250]);

      const accepted = [];
      for (const recipient of recipients) {
        const reply = await command('RCPT TO:<' + recipient + '>', 'RCPT_TO', [250, 251]);
        if (reply.code === 250 || reply.code === 251) accepted.push(recipient);
      }

      await command('DATA', 'DATA', [354]);
      socket.write(dotStuff(raw) + '.' + CRLF);
      const stored = await reader.read();
      transcript.push({ command: '(message body)', reply: stored.code + ' ' + stored.text });
      if (stored.code !== 250) throw new Error('SMTP_MESSAGE_REFUSED: ' + stored.code + ' ' + stored.text);

      try {
        await command('QUIT', 'QUIT', [221]);
      } catch (err) {
        // The message is already accepted; a server that drops the line on QUIT has not unsent it.
        transcript.push({ command: 'QUIT', reply: 'ignored: ' + String(err && err.message) });
      }

      return { response: stored.code + ' ' + stored.text, accepted, transcript };
    } finally {
      try { socket.destroy(); } catch (err) { /* the conversation is over either way */ }
    }
  }

  function upgrade(socket) {
    return new Promise((resolve, reject) => {
      const secured = tls.connect(Object.assign({}, tlsOptions, { socket, servername }), () => resolve(secured));
      secured.setTimeout(timeoutMs, () => {
        secured.destroy();
        reject(new Error('SMTP_TIMEOUT'));
      });
      secured.once('error', (err) => reject(new Error('SMTP_STARTTLS_FAILED: ' + (err && (err.code || err.message) ? (err.code || err.message) : 'unknown'))));
    });
  }

  return { send, host, port, secure };
}

// AUTH PLAIN wants base64 of "\0user\0pass". The secret is turned into wire bytes here and
// nowhere else, which is what keeps it out of every other layer.
function base64Credentials(user, pass) {
  return base64('\u0000' + String(user) + '\u0000' + String(pass));
}

function toBase64(text) {
  return base64(String(text));
}

module.exports = { createSmtpClient, dotStuff, redact, base64Credentials };
