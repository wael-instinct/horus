'use strict';
// The two tools that reach the world. These tests do not trust a return value: they read the wire.
//
//   - the search parser runs over a page captured from a real DuckDuckGo response, so the parsing
//     rule is tested without depending on the network;
//   - the mail tests start a real SMTP server on a local port and assert what actually arrived,
//     including the STARTTLS upgrade and the AUTH exchange;
//   - both still go through the gate and the ledger, which is what makes them HORUS tools and not
//     just HTTP calls with a wrapper.
const a = require('./assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { createAgent } = require('../agent/agent');
const { createScriptedApproval } = require('../agent/approval');
const { createSearch, parseDuckDuckGo, unwrapDuckDuckGoLink, libraryProvider, cliProvider } = require('../agent/search');
const { createMailer, composeMessage } = require('../agent/mailer');
const { createTestSmtpServer } = require('./fixtures/smtp-server');
const { humanKeyOptions } = require('./human');

const ROOT = path.join(__dirname, '..');
const AUTHORITY = { kind: 'human', userId: 'user-wael' };
const SEND_ONLY = 'send an email to inbox@example.com';

// The temp workspace is created and remembered by tests/tmp.js, which removes it on exit.
const tempWorkspace = require('./tmp').tempWorkspace;

function makeAgent(extra) {
  const lines = [];
  const workspace = tempWorkspace();
  const agent = createAgent(Object.assign({
    userId: 'user-wael',
    workspace,
    out: (line) => lines.push(String(line)),
    approval: createScriptedApproval({ answers: ['y'] }),
    env: {},
    mode: 'scripted'
  }, humanKeyOptions(), extra || {}));
  return { agent, lines, workspace, text: () => lines.join('\n') };
}

function fakeResponse(body, opts) {
  const options = opts || {};
  return {
    ok: options.ok !== false,
    status: options.status || 200,
    text: async () => String(body),
    json: async () => (typeof body === 'string' ? JSON.parse(body) : body)
  };
}

function walk(dir, out) {
  const found = out || [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, found);
    else if (entry.name.endsWith('.js')) found.push(full);
  }
  return found;
}

const FIXTURE_PAGE = fs.readFileSync(path.join(__dirname, 'fixtures', 'ddg-results.html'), 'utf8');

module.exports = [
  {
    name: 'TOOLS - the DuckDuckGo parser reads a saved live page into titles, links and snippets',
    fn: async () => {
      const results = parseDuckDuckGo(FIXTURE_PAGE, { limit: 5 });
      a.equal(results.length, 5, 'five results out of the saved page');
      for (const row of results) {
        a.ok(/^https:\/\//.test(row.url), 'every url is an absolute https link: ' + row.url);
        a.ok(!/duckduckgo\.com\/l\//.test(row.url), 'the redirect wrapper is unwrapped');
        a.ok(!/duckduckgo\.com\/y\.js/.test(row.url), 'ad clicks are not results');
        a.ok(row.title.length > 5, 'the title survived: ' + row.title);
        a.ok(row.snippet.length > 0, 'the snippet came with it');
        a.ok(!/&amp;|&lt;|&#x27;/.test(row.title + row.snippet), 'entities are decoded');
      }
      a.ok(results.some((row) => /learn\.microsoft\.com|ibm\.com/.test(row.url)), 'the real pages are in there');
      a.equal(unwrapDuckDuckGoLink('//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fa%3Fb%3D1&rut=x'), 'https://example.com/a?b=1');
    }
  },
  {
    name: 'TOOLS - the live search asks DuckDuckGo and returns what the page held',
    fn: async () => {
      const seen = [];
      const search = createSearch({
        provider: 'duckduckgo',
        transport: async (url, init) => {
          seen.push({ url, headers: (init && init.headers) || {} });
          return fakeResponse(FIXTURE_PAGE);
        }
      });
      const found = await search.search('AI agent governance');
      a.equal(found.engine, 'duckduckgo');
      a.equal(found.live, true);
      a.equal(found.results.length, 5);
      a.ok(seen[0].url.startsWith('https://html.duckduckgo.com/html/?q=AI%20agent%20governance'), 'the query went into the url: ' + seen[0].url);
      a.ok(/Mozilla/.test(seen[0].headers['user-agent'] || ''), 'a browser user agent, because a bot string gets a challenge page');
    }
  },
  {
    name: 'TOOLS - a page with nothing parseable throws, and a page that says "no results" returns none',
    fn: async () => {
      const broken = createSearch({
        provider: 'duckduckgo',
        transport: async () => fakeResponse('<html><body>nothing here</body></html>')
      });
      await a.rejects(() => broken.search('anything'), /SEARCH_UNPARSEABLE/, 'a blocked page must not look like an empty world');

      const empty = createSearch({
        provider: 'duckduckgo',
        transport: async () => fakeResponse('<html><body><div class="no-results">No results found</div></body></html>')
      });
      const found = await empty.search('zzzz-no-such-thing');
      a.equal(found.results.length, 0, 'an honest empty answer is still an answer');
    }
  },
  {
    name: 'TOOLS - Brave sends the key in a header, maps its JSON, and never echoes the key back',
    fn: async () => {
      const key = 'brave-test-key-0123456789';
      let seenHeaders = null;
      const search = createSearch({
        provider: 'brave',
        apiKey: key,
        transport: async (url, init) => {
          seenHeaders = init.headers;
          return fakeResponse({
            web: {
              results: [
                { title: 'Agent governance', url: 'https://example.com/gov', description: 'a page about it' },
                { title: 'Second', url: 'https://example.com/two', description: 'another' }
              ]
            }
          });
        }
      });
      const found = await search.search('governance');
      a.equal(seenHeaders['x-subscription-token'], key, 'the key rides in the subscription header');
      a.equal(found.results.length, 2);
      a.equal(found.results[0].url, 'https://example.com/gov');
      a.equal(found.results[0].snippet, 'a page about it');
      a.ok(!JSON.stringify(found).includes(key), 'the key is not in what comes back');
      a.ok(!JSON.stringify(search.describe()).includes(key), 'the key is not in the description either');
    }
  },
  {
    name: 'TOOLS - the library default stays offline and the command line default is the live web',
    fn: async () => {
      a.equal(libraryProvider({}), 'offline', 'a library call does not need the network to be correct');
      a.equal(cliProvider({}), 'duckduckgo', 'a person typing a command gets a real search');
      a.equal(libraryProvider({ HORUS_SEARCH_URL: 'https://s.example' }), 'http');
      a.equal(cliProvider({ HORUS_SEARCH_KEY: 'k' }), 'brave');
      a.equal(cliProvider({ HORUS_SEARCH_PROVIDER: 'offline' }), 'offline', 'and either can be told otherwise');
      a.equal(createSearch({ env: {} }).provider, 'offline');
    }
  },
  {
    name: 'TOOLS - an Arabic subject is encoded, the body decodes back, and a newline cannot inject a header',
    fn: async () => {
      const arabic = 'تقرير حوكمة الوكلاء';
      const body = 'مرحبا\n.سطر يبدأ بنقطة\nوشكراً';
      const message = composeMessage({
        from: 'sender@example.com',
        to: 'inbox@example.com',
        subject: arabic,
        body,
        messageId: 'msg-test-1',
        date: new Date('2026-12-13T19:00:00.000Z')
      });
      a.ok(/Subject: =\?UTF-8\?B\?/.test(message.raw), 'a non-ASCII subject is an RFC 2047 word');
      a.equal(message.encoding, 'base64');
      a.ok(!/[\u0600-\u06FF]/.test(message.raw), 'no raw Arabic bytes on the wire');
      const bodyPart = message.raw.split('\r\n\r\n')[1].replace(/\r\n/g, '');
      a.equal(Buffer.from(bodyPart, 'base64').toString('utf8'), body, 'the body decodes back to exactly what was written');

      const injected = composeMessage({
        from: 'sender@example.com',
        to: 'inbox@example.com',
        subject: 'hello\r\nBcc: sneaky@example.com',
        body: 'x'
      });
      const headerBlock = injected.raw.split('\r\n\r\n')[0];
      const bccLines = headerBlock.split('\r\n').filter((line) => /^Bcc:/i.test(line));
      a.equal(bccLines.length, 0, 'a newline in the subject cannot become a header');
      a.ok(/^Subject: hello Bcc: sneaky@example.com$/m.test(headerBlock), 'it stays one flattened subject line');
    }
  },
  {
    name: 'TOOLS - email.send over real SMTP: the server receives the message and the ledger records it',
    fn: async () => {
      // A server that offers STARTTLS, because a plaintext one is now refused: the fixture's
      // certificate is self-signed, so the client is told not to reject it.
      const server = await createTestSmtpServer({});
      try {
        const mailer = createMailer({
          host: '127.0.0.1',
          port: server.port,
          from: 'horus@test.local',
          transport: 'smtp',
          tlsOptions: { rejectUnauthorized: false }
        });
        const h = makeAgent({ mailer });
        const result = await h.agent.run({ request: SEND_ONLY, lang: 'en', authority: AUTHORITY });

        a.equal(result.status, 'COMPLETED', 'the run completed: ' + h.text());
        a.equal(server.state.messages.length, 1, 'exactly one message arrived at the server');
        const arrived = server.state.messages[0].raw;
        a.ok(/^To: inbox@example\.com$/m.test(arrived), 'the recipient is on the wire');
        a.ok(/^Subject: /m.test(arrived), 'the subject is on the wire');
        a.ok(/^Message-ID: <msg-/m.test(arrived), 'the message carries an id');
        a.ok(arrived.includes('horus@test.local'), 'the sender is on the wire');

        const step = result.results[0];
        a.equal(step.action, 'email.send');
        const data = step.outcome.result.data;
        a.equal(data.sent, true);
        a.equal(data.transport, 'smtp');
        a.ok(/^250/.test(data.response), 'the server acceptance line is in the result: ' + data.response);
        a.ok(h.text().includes('the server accepted it'), 'the human line says the server took it');

        const executed = (await h.agent.horus.ledger.list()).filter((e) => e.type === 'tool.executed' && e.data.action === 'email.send');
        a.equal(executed.length, 1, 'the send is in the chain');
        const verified = (await h.agent.horus.ledger.list()).filter((e) => e.type === 'verification.result' && e.data.action === 'email.send');
        a.equal(verified[0].data.passed, true, 'and it verified');
        a.ok(h.agent.horus.ledger.verifyChain().ok, 'the chain still verifies');

        const copy = path.join(h.workspace, data.path);
        a.ok(fs.existsSync(copy), 'a copy of the exact bytes is on disk');
        a.ok(fs.readFileSync(copy, 'utf8').includes('To: inbox@example.com'));
      } finally {
        await server.close();
      }
    }
  },
  {
    name: 'TOOLS - SMTP AUTH PLAIN logs in for real and the password never reaches the result or the ledger',
    fn: async () => {
      const server = await createTestSmtpServer({ auth: ['PLAIN'] });
      const password = 'correct-horse-battery-9';
      try {
        const mailer = createMailer({
          host: '127.0.0.1',
          port: server.port,
          user: 'horus@test.local',
          pass: password,
          from: 'horus@test.local',
          transport: 'smtp',
          tlsOptions: { rejectUnauthorized: false }
        });
        const h = makeAgent({ mailer });
        const result = await h.agent.run({ request: SEND_ONLY, lang: 'en', authority: AUTHORITY });

        a.equal(result.status, 'COMPLETED');
        a.equal(server.state.auth.length, 1, 'the server saw one authentication');
        a.equal(server.state.auth[0].mechanism, 'PLAIN');
        a.equal(server.state.auth[0].user, 'horus@test.local');
        a.equal(server.state.auth[0].pass, password, 'the login really arrived, decoded by the server');

        const transcript = JSON.stringify(result.results[0].outcome.result.data.transcript);
        a.ok(/AUTH PLAIN <redacted>/.test(transcript), 'the transcript keeps the command and drops the secret');
        a.ok(!transcript.includes(password), 'the password is not in the transcript');
        a.ok(!JSON.stringify(result).includes(password), 'the password is not in the run result');
        a.ok(!JSON.stringify((await h.agent.horus.ledger.list())).includes(password), 'the password is not in the ledger');
        a.ok(!h.text().includes(password), 'the password is not on the terminal');
      } finally {
        await server.close();
      }
    }
  },
  {
    name: 'TOOLS - a recipient the server refuses fails the step and nothing is reported as sent',
    fn: async () => {
      const server = await createTestSmtpServer({ rejectRcpt: true });
      try {
        const mailer = createMailer({
          host: '127.0.0.1', port: server.port, from: 'horus@test.local', transport: 'smtp',
          tlsOptions: { rejectUnauthorized: false }
        });
        const h = makeAgent({ mailer });
        const result = await h.agent.run({ request: SEND_ONLY, lang: 'en', authority: AUTHORITY });

        a.equal(server.state.messages.length, 0, 'no message was accepted');
        a.notEqual(result.status, 'COMPLETED', 'a refused recipient is not a completed task');
        const failure = (await h.agent.horus.ledger.list()).find((e) => e.type === 'tool.failed');
        a.ok(failure, 'the failure is in the ledger');
        a.ok(/SMTP_RCPT_TO/.test(failure.data.error), 'with the server code and stage: ' + failure.data.error);
        a.ok(!h.text().includes('the server accepted it'), 'the terminal never claims a delivery');
      } finally {
        await server.close();
      }
    }
  },
  {
    name: 'TOOLS - STARTTLS is taken when the server offers it, and the message goes over the encrypted channel',
    fn: async () => {
      const server = await createTestSmtpServer({ auth: ['PLAIN'] });
      try {
        const mailer = createMailer({
          host: '127.0.0.1',
          port: server.port,
          user: 'horus@test.local',
          pass: 'secret-pass',
          from: 'horus@test.local',
          transport: 'smtp',
          tlsOptions: { rejectUnauthorized: false } // the fixture's certificate is self-signed
        });
        const h = makeAgent({ mailer });
        const result = await h.agent.run({ request: SEND_ONLY, lang: 'en', authority: AUTHORITY });

        a.equal(result.status, 'COMPLETED', 'the run completed: ' + h.text());
        a.equal(server.state.starttls, 1, 'the client asked for STARTTLS exactly once');
        a.equal(server.state.messages.length, 1, 'and the message arrived after the upgrade');
        const transcript = result.results[0].outcome.result.data.transcript.map((row) => row.command).join(',');
        a.ok(/STARTTLS/.test(transcript), 'the upgrade is in the transcript: ' + transcript);
        a.ok(server.state.commands.indexOf('STARTTLS') >= 0, 'the server saw the STARTTLS command');
        a.ok(server.state.commands.filter((line) => /^EHLO/.test(line)).length >= 2, 'EHLO again after the upgrade, as the protocol requires');
      } finally {
        await server.close();
      }
    }
  },
  {
    name: 'TOOLS - with no SMTP configured the message is written to outbox and the result says sent:false',
    fn: async () => {
      const h = makeAgent();
      const result = await h.agent.run({ request: SEND_ONLY, lang: 'en', authority: AUTHORITY });
      a.equal(result.status, 'COMPLETED');
      const data = result.results[0].outcome.result.data;
      a.equal(data.sent, false, 'a file is not a delivery');
      a.equal(data.transport, 'file');
      a.ok(/outbox/.test(data.path));
      a.ok(fs.existsSync(path.join(h.workspace, data.path)), 'the message is on disk');
      a.ok(/a file in outbox/.test(h.text()), 'and the terminal says so');
    }
  },
  {
    name: 'TOOLS - the network seam is three files, and the core still reaches none of it',
    fn: async () => {
      const agentFiles = walk(path.join(ROOT, 'agent'));
      const coreFiles = walk(path.join(ROOT, 'src'));
      // The authority is a runtime layer of its own now (the seam), so it is scanned with the
      // agent: every file that opens a socket has to be named, wherever it lives.
      const runtimeFiles = agentFiles.concat(walk(path.join(ROOT, 'authority')));
      const rel = (file) => path.relative(ROOT, file);

      const fetchUsers = agentFiles
        .filter((file) => fs.readFileSync(file, 'utf8').includes('fetch('))
        .map(rel).sort();
      a.equal(fetchUsers.join(','), ['agent/anchor.js', 'agent/mailer.relay.js', 'agent/ots.js', 'agent/search.js'].join(','), 'only the search and the anchor reach HTTP with fetch');

      // The model client speaks to an OpenAI-compatible endpoint over Node's own http/https, in
      // one named file, so the tree stays dependency-free and the socket stays visible.
      const httpUsers = agentFiles
        .filter((file) => /require\('(http|https)'\)/.test(fs.readFileSync(file, 'utf8')))
        .map(rel).sort();
      // The ui server listens on loopback; it never speaks http to anything. The model transport is
      // still the only file that opens an outbound request.
      a.equal(httpUsers.join(','), ['agent/model.http.js', 'agent/remote-signer.js', 'agent/ui-server.js'].join(','), 'the model transport speaks http, the child asks its server over http, and the ui server listens on it');

      const socketUsers = runtimeFiles
        .filter((file) => /require\('(net|tls)'\)/.test(fs.readFileSync(file, 'utf8')))
        .map(rel).sort();
      a.equal(socketUsers.join(','), ['agent/mailer.smtp.js', 'authority/client.js', 'authority/server.js'].join(','),
        'three files open a socket by hand: the SMTP client, and the two ends of the authority seam');

      const coreOffenders = coreFiles.filter((file) => /fetch\(|require\('(net|tls|http|https)'\)/.test(fs.readFileSync(file, 'utf8')));
      a.equal(coreOffenders.map(rel).join(','), '', 'the core still knows nothing about a network');
    }
  }
];
