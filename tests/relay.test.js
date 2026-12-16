'use strict';
// The relay is a new door into the system, so it gets the treatment a door deserves: every refusal
// is tested, not just the happy path. A real SMTP server and a real HTTP server, both local.
const a = require('./assert');
const { createRelay, recipientAllowed } = require('../tools/relay');
const { createTestSmtpServer } = require('./fixtures/smtp-server');
const { canonical, sha256 } = require('../src/canonical');
const { createMailer } = require('../agent/mailer');

const TOKEN = 'relay-test-token';

function listen(relay) {
  return new Promise((resolve) => relay.server.listen(0, '127.0.0.1', () => resolve(relay.server.address().port)));
}

function post(port, path, body, headers) {
  return fetch('http://127.0.0.1:' + port + path, {
    method: 'POST',
    headers: Object.assign({ 'content-type': 'application/json' }, headers || {}),
    body: JSON.stringify(body)
  });
}

function paramsHashFor(to, subject, body) {
  return sha256(canonical({ to, subject, body }));
}

module.exports = [
  {
    name: 'RELAY - the allowlist is exact addresses and domains, and nothing else',
    fn: async () => {
      const allow = ['someone@example.com', '@trusted.org'];
      a.equal(recipientAllowed(allow, 'someone@example.com'), true);
      a.equal(recipientAllowed(allow, 'SOMEONE@EXAMPLE.COM'), true, 'case does not matter');
      a.equal(recipientAllowed(allow, 'anyone@trusted.org'), true, 'a domain rule covers its addresses');
      a.equal(recipientAllowed(allow, 'anyone@evil-trusted.org'), false, 'a domain rule does not match a suffix trick');
      a.equal(recipientAllowed(allow, 'someone@example.com.evil.net'), false);
      a.equal(recipientAllowed(allow, ''), false);
    }
  },
  {
    name: 'RELAY - it refuses without a token, without an allowlist, and off the allowlist',
    fn: async () => {
      let err = null;
      try { createRelay({ token: '', allow: 'a@b.c' }); } catch (e) { err = e; }
      a.ok(err && /RELAY_NO_TOKEN/.test(err.message), 'no token, no relay');

      err = null;
      try { createRelay({ token: TOKEN, allow: '' }); } catch (e) { err = e; }
      a.ok(err && /RELAY_NO_ALLOWLIST/.test(err.message), 'no allowlist, no relay');

      const smtp = await createTestSmtpServer({});
      const relay = createRelay({
        token: TOKEN, allow: 'ok@example.com', from: 'horus@test.local', host: '127.0.0.1', port: smtp.port,
        tlsOptions: { rejectUnauthorized: false }
      });
      const port = await listen(relay);
      try {
        const noToken = await post(port, '/mail', { to: 'ok@example.com', subject: 's', body: 'b' });
        a.equal(noToken.status, 401, 'a request without the token is refused');

        const badRecipient = await post(port, '/mail', { to: 'other@example.com', subject: 's', body: 'b' }, { 'x-horus-token': TOKEN });
        a.equal(badRecipient.status, 403, 'a recipient off the allowlist is refused');

        const wrongHash = await post(port, '/mail', { to: 'ok@example.com', subject: 's', body: 'b', paramsHash: 'nope' }, { 'x-horus-token': TOKEN });
        a.equal(wrongHash.status, 403, 'a payload that does not match the named parameters is refused');

        a.equal(smtp.state.messages.length, 0, 'nothing was sent while it was refusing');
      } finally {
        relay.server.close();
        await smtp.close();
      }
    }
  },
  {
    name: 'RELAY - a good request is delivered over real SMTP, and the rate limit then stops the next one',
    fn: async () => {
      const smtp = await createTestSmtpServer({});
      const relay = createRelay({
        token: TOKEN, allow: 'ok@example.com', rate: 2, from: 'horus@test.local', host: '127.0.0.1', port: smtp.port,
        tlsOptions: { rejectUnauthorized: false }
      });
      const port = await listen(relay);
      try {
        const hash = paramsHashFor('ok@example.com', 'hello', 'from the page');
        const good = await post(port, '/mail', { to: 'ok@example.com', subject: 'hello', body: 'from the page', paramsHash: hash }, { 'x-horus-token': TOKEN, 'x-horus-approval': hash });
        const body = await good.json();
        a.equal(good.status, 200, 'the relay accepted it: ' + JSON.stringify(body));
        a.equal(body.sent, true);
        a.equal(smtp.state.messages.length, 1, 'the message reached the SMTP server');
        a.ok(/^To: ok@example\.com$/m.test(smtp.state.messages[0].raw), 'with the approved recipient on the wire');

        const second = await post(port, '/mail', { to: 'ok@example.com', subject: 'hello', body: 'from the page', paramsHash: hash }, { 'x-horus-token': TOKEN });
        a.equal(second.status, 200, 'the second one is inside the limit');

        const third = await post(port, '/mail', { to: 'ok@example.com', subject: 'hello', body: 'from the page', paramsHash: hash }, { 'x-horus-token': TOKEN });
        a.equal(third.status, 429, 'the third one is rate limited');
        a.equal(smtp.state.messages.length, 2, 'and it did not reach the SMTP server');
      } finally {
        relay.server.close();
        await smtp.close();
      }
    }
  },
  {
    name: 'RELAY - the browser mail client talks to it, and reports the relay as the transport',
    fn: async () => {
      const smtp = await createTestSmtpServer({});
      const relay = createRelay({
        token: TOKEN, allow: 'ok@example.com', rate: 10, from: 'horus@test.local', host: '127.0.0.1', port: smtp.port,
        tlsOptions: { rejectUnauthorized: false }
      });
      const port = await listen(relay);
      try {
        // This is the path a page takes: the mailer with a relay URL instead of SMTP settings.
        const mailer = createMailer({ relayUrl: 'http://127.0.0.1:' + port, relayToken: TOKEN, from: 'horus@test.local', transport: 'smtp' });
        a.equal(mailer.configured(), true, 'a relay counts as configured');
        a.equal(mailer.describe().transport, 'relay', 'and it describes itself as a relay');

        const hash = paramsHashFor('ok@example.com', 'from the page', 'hello there');
        const sent = await mailer.send({ to: 'ok@example.com', subject: 'from the page', body: 'hello there', messageId: 'msg-relay-1', paramsHash: hash });
        a.equal(sent.sent, true);
        a.equal(sent.transport, 'relay');
        a.equal(smtp.state.messages.length, 1, 'the message really went out through SMTP behind the relay');

        let err = null;
        try {
          await mailer.send({ to: 'nope@example.com', subject: 'x', body: 'y', messageId: 'msg-relay-2', paramsHash: paramsHashFor('nope@example.com', 'x', 'y') });
        } catch (e) { err = e; }
        a.ok(err && /RELAY_REFUSED/.test(err.message), 'a refused recipient surfaces as a refusal, not a silent success');
      } finally {
        relay.server.close();
        await smtp.close();
      }
    }
  }
];
