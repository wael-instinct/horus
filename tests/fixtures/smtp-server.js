'use strict';
// A real SMTP server for the tests: a TCP listener that speaks the protocol, on an ephemeral port,
// with STARTTLS available from a throwaway self-signed certificate.
//
// It is not a mock of our client. It is the other end of the wire: the test asserts what arrived
// over the socket, so a client that only looks correct in its own return value fails here.
const net = require('net');
const tls = require('tls');
const fs = require('fs');
const path = require('path');

function createTestSmtpServer(opts) {
  const options = opts || {};
  const secureContext = options.tls === false ? null : tls.createSecureContext({
    key: fs.readFileSync(path.join(__dirname, 'tls-key.pem')),
    cert: fs.readFileSync(path.join(__dirname, 'tls-cert.pem'))
  });
  const state = {
    messages: [],
    commands: [],
    sessions: 0,
    auth: [],
    starttls: 0,
    connections: 0
  };

  const server = net.createServer((raw) => {
    state.sessions += 1;
    state.connections += 1;
    let buffer = '';
    let socket = raw;
    let inData = false;
    let dataLines = [];
    let authStage = null;
    let authUser = null;
    let secured = false;

    const write = (line) => socket.write(line + '\r\n');

    function onData(chunk) {
      buffer += chunk.toString('utf8');
      let index = buffer.indexOf('\r\n');
      while (index >= 0) {
        const line = buffer.slice(0, index);
        buffer = buffer.slice(index + 2);
        handle(line);
        index = buffer.indexOf('\r\n');
      }
    }

    function attach(target) {
      target.on('data', onData);
      target.on('error', () => { /* a test client hanging up is not a failure */ });
    }

    function handle(line) {
      if (inData) {
        if (line === '.') {
          inData = false;
          state.messages.push({ raw: dataLines.join('\r\n'), at: new Date().toISOString() });
          write('250 2.0.0 Ok: queued as TEST-' + state.messages.length);
          dataLines = [];
          return;
        }
        dataLines.push(line.startsWith('..') ? line.slice(1) : line);
        return;
      }
      state.commands.push(line);
      const upper = line.toUpperCase();

      if (authStage === 'user') {
        authUser = Buffer.from(line, 'base64').toString('utf8');
        authStage = 'pass';
        write('334 UGFzc3dvcmQ6');
        return;
      }
      if (authStage === 'pass') {
        const pass = Buffer.from(line, 'base64').toString('utf8');
        state.auth.push({ mechanism: 'LOGIN', user: authUser, pass });
        authStage = null;
        write('235 2.7.0 Authentication successful');
        return;
      }

      if (upper.startsWith('EHLO') || upper.startsWith('HELO')) {
        const lines = ['250-horus-test greets you'];
        if (secureContext && !secured) lines.push('250-STARTTLS');
        if (options.auth) lines.push('250-AUTH ' + options.auth.join(' '));
        lines.push('250-SIZE 10240000');
        lines.push('250 HELP');
        socket.write(lines.join('\r\n') + '\r\n');
        return;
      }
      if (upper === 'STARTTLS') {
        if (!secureContext) {
          write('454 TLS not available');
          return;
        }
        write('220 2.0.0 Ready to start TLS');
        state.starttls += 1;
        secured = true;
        const upgraded = new tls.TLSSocket(raw, { isServer: true, secureContext });
        socket = upgraded;
        attach(upgraded);
        return;
      }
      if (upper.startsWith('AUTH PLAIN')) {
        const b64 = line.split(/\s+/)[2] || '';
        const decoded = Buffer.from(b64, 'base64').toString('utf8').split('\u0000');
        state.auth.push({ mechanism: 'PLAIN', user: decoded[1], pass: decoded[2] });
        if (options.rejectAuth) {
          write('535 5.7.8 Authentication credentials invalid');
          return;
        }
        write('235 2.7.0 Authentication successful');
        return;
      }
      if (upper === 'AUTH LOGIN') {
        authStage = 'user';
        write('334 VXNlcm5hbWU6');
        return;
      }
      if (upper.startsWith('MAIL FROM')) {
        write('250 2.1.0 Ok');
        return;
      }
      if (upper.startsWith('RCPT TO')) {
        if (options.rejectRcpt) {
          write('550 5.1.1 no such user here');
          return;
        }
        write('250 2.1.5 Ok');
        return;
      }
      if (upper === 'DATA') {
        inData = true;
        write('354 End data with <CR><LF>.<CR><LF>');
        return;
      }
      if (upper === 'QUIT') {
        write('221 2.0.0 Bye');
        socket.end();
        return;
      }
      if (upper === 'RSET' || upper === 'NOOP') {
        write('250 2.0.0 Ok');
        return;
      }
      write('500 5.5.2 Command not recognized');
    }

    attach(raw);
    write('220 horus-test ESMTP ready');
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      resolve({
        port,
        host: '127.0.0.1',
        state,
        close() {
          return new Promise((done) => server.close(() => done()));
        }
      });
    });
  });
}

module.exports = { createTestSmtpServer };
