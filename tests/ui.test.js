'use strict';
// The page and the server behind it. These tests hold the two rules the server exists to keep:
// loopback or nothing, and no request without the token. They also hold the claim that the server is
// a client of the authority rather than a second way into it: it holds no tool handler, and the
// approval it carries is a signature the authority verifies, not a decision it makes.
const a = require('./assert');
const fs = require('fs');
const path = require('path');
const http = require('http');
const { createAgent } = require('../agent/agent');
const { createUiServer, isLoopback } = require('../agent/ui-server');
const humanKey = require('../agent/human-key');

const ROOT = path.join(__dirname, '..');
const tempWorkspace = require('./tmp').tempWorkspace;
const PASS = 'correct horse battery staple';
const AUTHORITY = { kind: 'human', userId: 'user-wael' };

// A workspace with an enrolled human key and a running authority, which is what the page needs.
function rig() {
  const ws = tempWorkspace('ui');
  humanKey.enrolHumanKey({ dir: path.join(ws, 'state'), passphrase: PASS });
  // No humanKeyOptions here: the workspace's own enrolled key is the one the authority verifies
  // against, and the page signs with the passphrase that opens it.
  createAgent({
    userId: 'user-wael', workspace: ws, out: () => {}, env: {}, mode: 'scripted', approval: { ask: async () => true }
  });
  return ws;
}

function request(url, options) {
  const opts = options || {};
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method: opts.method || 'GET', headers: opts.headers || {} }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(body); } catch (err) { json = null; }
        resolve({ status: res.statusCode, headers: res.headers, body, json });
      });
    });
    req.on('error', reject);
    if (opts.body) req.write(JSON.stringify(opts.body));
    req.end();
  });
}

// Call the server's own request handler with a peer address the way Node would, so the loopback
// guard can be tested without a second machine.
function callAsPeer(server, remoteAddress, options) {
  const opts = options || {};
  const handler = server.listeners('request')[0];
  const result = { status: null, body: null };
  return new Promise((resolve) => {
    const res = {
      writeHead(status) { result.status = status; },
      end(text) { result.body = text; resolve(result); }
    };
    const req = {
      method: opts.method || 'GET',
      url: opts.url || '/',
      headers: opts.headers || {},
      socket: { remoteAddress },
      on() {},
      destroy() {}
    };
    handler(req, res);
  });
}

module.exports = [
  {
    name: 'UI - a request without the token is refused, and so is a wrong one',
    fn: async () => {
      const ws = rig();
      const ui = createUiServer({ workspace: ws });
      const listening = await ui.listen('127.0.0.1');
      try {
        const noToken = await request('http://127.0.0.1:' + listening.port + '/api/ping');
        a.equal(noToken.status, 401, 'no token is a refusal');
        a.ok(/BAD_TOKEN/.test(noToken.body), 'and it says which rule: ' + noToken.body);

        const wrong = await request('http://127.0.0.1:' + listening.port + '/api/ping', { headers: { 'x-horus-token': 'not-the-token' } });
        a.equal(wrong.status, 401, 'a wrong token is a refusal too');

        const page = await request('http://127.0.0.1:' + listening.port + '/');
        a.equal(page.status, 401, 'the page itself is not served without the token');

        const ok = await request('http://127.0.0.1:' + listening.port + '/api/ping', { headers: { 'x-horus-token': ui.token } });
        a.equal(ok.status, 200, 'with the token it answers: ' + ok.body);
        a.ok(ok.json && ok.json.ok, 'and the answer is the authority it is talking to');
        a.ok(ok.json.publicKeyPem, 'it reports the authority public key, not a key of its own');
      } finally {
        await ui.close();
      }
    }
  },
  {
    name: 'UI - a peer that is not this machine cannot reach the approval route',
    fn: async () => {
      const ws = rig();
      const ui = createUiServer({ workspace: ws });
      const listening = await ui.listen('127.0.0.1');
      try {
        // The guard is on the connection, so the test puts a LAN address on the socket.
        a.equal(isLoopback({ socket: { remoteAddress: '192.168.1.44' } }), false, 'a LAN address is not loopback');
        a.equal(isLoopback({ socket: { remoteAddress: '::ffff:127.0.0.1' } }), true, 'the IPv4-mapped form of loopback is loopback');
        a.equal(isLoopback({ socket: { remoteAddress: '::1' } }), true, 'IPv6 loopback is loopback');

        const lan = await callAsPeer(ui.server, '192.168.1.44', {
          method: 'POST',
          url: '/api/approve',
          headers: { 'x-horus-token': ui.token, 'content-type': 'application/json' }
        });
        a.equal(lan.status, 403, 'an approval from a LAN peer is refused: ' + lan.body);
        a.ok(/LOOPBACK_ONLY/.test(lan.body), 'and it says why: ' + lan.body);

        // Even a GET, even with the right token: the rule is the peer, not the route.
        const lanRead = await callAsPeer(ui.server, '10.0.0.7', { url: '/api/ledger', headers: { 'x-horus-token': ui.token } });
        a.equal(lanRead.status, 403, 'a read from a LAN peer is refused too');

        const loop = await callAsPeer(ui.server, '127.0.0.1', { url: '/api/ping', headers: { 'x-horus-token': ui.token } });
        a.equal(loop.status, 200, 'the same request from this machine is answered');
      } finally {
        await ui.close();
      }
    }
  },
  {
    name: 'UI - the page is one file, holds no key, and says what it cannot protect',
    fn: async () => {
      const ws = rig();
      const ui = createUiServer({ workspace: ws });
      const listening = await ui.listen('127.0.0.1');
      try {
        const page = await request('http://127.0.0.1:' + listening.port + '/?t=' + ui.token);
        a.equal(page.status, 200, 'the page is served with the token in the URL');
        a.ok(/dir="ltr"/.test(page.body), 'the default page is left to right');
        a.ok(/viewport/.test(page.body), 'it is a real page for a real screen');
        a.ok(/x-horus-token/.test(page.body), 'the page carries the token in a header, not in every URL');
        a.ok(/loopback/.test(page.body), 'and it says the passphrase crosses loopback in the clear');
        a.ok(/root/.test(page.body), 'naming the attacker that limit does not cover');
        a.ok(!/BEGIN (PRIVATE|OPENSSH) KEY/.test(page.body), 'no key material in the page');
        a.ok(!/kernelKeyInfo|privateKey/.test(page.body), 'and nothing that could sign');

        const arabic = await request('http://127.0.0.1:' + listening.port + '/?t=' + ui.token + '&lang=ar');
        a.ok(/dir="rtl"/.test(arabic.body), 'the Arabic page is right to left');
        a.ok(/البوابة/.test(arabic.body), 'and it is in Arabic: the gate tab is البوابة');
        const english = await request('http://127.0.0.1:' + listening.port + '/?t=' + ui.token + '&lang=en');
        a.ok(/dir="ltr"/.test(english.body), 'the English page is left to right');
      } finally {
        await ui.close();
      }
    }
  },
  {
    name: 'UI - an approval is signed here and verified by the authority, and a wrong passphrase records nothing',
    fn: async () => {
      const ws = rig();
      const ui = createUiServer({ workspace: ws });
      const listening = await ui.listen('127.0.0.1');
      const base = 'http://127.0.0.1:' + listening.port;
      const headers = { 'x-horus-token': ui.token, 'content-type': 'application/json' };
      try {
        const params = { to: 'demo@example.com', subject: 's', body: 'b' };
        const wrong = await request(base + '/api/approve', {
          method: 'POST',
          headers,
          body: { taskId: 'task-ui-1', action: 'email.send', riskLevel: 'R3', params, passphrase: 'not the passphrase' }
        });
        a.equal(wrong.status, 401, 'a wrong passphrase is refused: ' + wrong.body);
        const afterWrong = await request(base + '/api/approvals', { headers });
        a.equal(afterWrong.json.approvals.length, 0, 'and nothing was recorded');

        const good = await request(base + '/api/approve', {
          method: 'POST',
          headers,
          body: { taskId: 'task-ui-1', action: 'email.send', riskLevel: 'R3', params, passphrase: PASS }
        });
        a.equal(good.status, 200, 'the right passphrase records an approval: ' + good.body);
        a.ok(good.json.approval && good.json.approval.id, 'the authority made the record, not the server');

        const after = await request(base + '/api/approvals', { headers });
        a.equal(after.json.approvals.length, 1, 'one approval is on record');
        a.equal(after.json.approvals[0].taskId, 'task-ui-1', 'bound to the task the page named');
        // The kernel only records an approval when the statement verifies, so a 200 here is the
        // authority's verification; the record names the human and carries the statement.
        a.equal(after.json.approvals[0].approvedBy.kind, 'human', 'the record names the human it was given for');
        // What the record keeps is the hash of the statement it verified, not the signature: a
        // nonce and a statementHash are there only when the kernel verified a signed statement.
        a.ok(after.json.approvals[0].statement && after.json.approvals[0].statement.statementHash,
          'and the record keeps the hash of the statement the authority verified: ' + JSON.stringify(after.json.approvals[0].statement));
      } finally {
        await ui.close();
      }
    }
  },
  {
    name: 'UI - the ledger route returns the authority\'s verdict with the rows',
    fn: async () => {
      const ws = rig();
      const ui = createUiServer({ workspace: ws });
      const listening = await ui.listen('127.0.0.1');
      try {
        const out = await request('http://127.0.0.1:' + listening.port + '/api/ledger', { headers: { 'x-horus-token': ui.token } });
        a.equal(out.status, 200);
        a.ok(Array.isArray(out.json.events), 'the rows are there');
        a.ok(out.json.verdict && out.json.verdict.ok === true, 'and the verdict is the authority\'s: ' + JSON.stringify(out.json.verdict));
        a.ok(Object.prototype.hasOwnProperty.call(out.json.verdict, 'anchored'),
          'it carries the checkpoint answer only the authority can give');
      } finally {
        await ui.close();
      }
    }
  },
  {
    // The first thing a person sees when the daemon is down or the link is old is the one message
    // that must not be in English on an Arabic page. The browser's own failure string is banned,
    // and both sentences have to be in both languages.
    name: 'UI - a failure is phrased in the page\'s language, never by the browser',
    fn: async () => {
      const ws = rig();
      const ui = createUiServer({ workspace: ws });
      const listening = await ui.listen('127.0.0.1');
      const base = 'http://127.0.0.1:' + listening.port;
      try {
        const en = await request(base + '/?t=' + ui.token + '&lang=en');
        const ar = await request(base + '/?t=' + ui.token + '&lang=ar');
        a.ok(/The local server is not answering/.test(en.body), 'the English page says the server is down, and what to do');
        a.ok(/This link is out of date/.test(en.body), 'and that an old link is old');
        a.ok(/السيرفر المحلي مش بيرد/.test(ar.body), 'the Arabic page says the same in Arabic');
        a.ok(/الرابط ده قديم/.test(ar.body), 'and that the link is out of date');
        a.ok(!/Failed to fetch/.test(en.body) && !/Failed to fetch/.test(ar.body), 'the browser\'s own failure string is not in the page');
        const source = fs.readFileSync(path.join(ROOT, 'agent', 'ui-server.js'), 'utf8') + fs.readFileSync(path.join(ROOT, 'web', 'ui.page.html'), 'utf8');
        a.ok(/\.catch\(function \(\) \{[\s\S]{0,120}NO_SERVER/.test(source), 'a failed fetch becomes a named failure, not a browser string');
        a.ok(/status === 401[\s\S]{0,160}STALE_LINK/.test(source), 'a 401 becomes "the link is out of date", not a status code');
      } finally {
        await ui.close();
      }
    }
  },
  {
    // It is honest and it stays, but it cannot be five lines of grey before the first control on a
    // 390px screen. The first sentence shows; the rest is behind a tap.
    name: 'UI - the limit is one line until it is asked for, in both languages',
    fn: async () => {
      const ws = rig();
      const ui = createUiServer({ workspace: ws });
      const listening = await ui.listen('127.0.0.1');
      const base = 'http://127.0.0.1:' + listening.port;
      try {
        for (const [lang, first, more] of [
          ['en', 'This page only answers this machine.', 'not against root on this machine'],
          ['ar', 'الصفحة دي بترد على الجهاز ده بس.', 'مش ضد root على الجهاز ده']
        ]) {
          const page = await request(base + '/?t=' + ui.token + '&lang=' + lang);
          a.ok(/<details[^>]*id="limit-note"/.test(page.body), lang + ': the limit is a disclosure');
          a.ok(new RegExp('<summary[^>]*id="limit-summary"').test(page.body), lang + ': with a summary that can be tapped');
          a.ok(page.body.includes(first), lang + ': the visible line is the first sentence');
          a.ok(first.length < 60, lang + ': and it is short enough to be one line');
          a.ok(page.body.includes(more), lang + ': the full text is still there, unshortened');
        }
      } finally {
        await ui.close();
      }
    }
  },
  {
    // The page exists to show a person exactly what they are approving. A JSON dump inside a
    // mixed-direction page is scrambled by the bidi algorithm - a key name and an Arabic value end
    // up in one run - so the parameters are a list, one value per line, each with its own direction.
    name: 'UI - the parameters are a list with their own direction, never a JSON dump',
    fn: async () => {
      const ws = rig();
      const ui = createUiServer({ workspace: ws });
      const listening = await ui.listen('127.0.0.1');
      const base = 'http://127.0.0.1:' + listening.port;
      try {
        const page = await request(base + '/?t=' + ui.token);
        a.ok(/renderParams/.test(page.body), 'the page has a parameter renderer');
        a.ok(!/JSON\.stringify\(step\.params/.test(page.body), 'it no longer dumps the parameters as JSON');
        a.ok(/unicode-bidi:\s*plaintext/.test(page.body), 'each value keeps its own direction');
        a.ok(/setAttribute\('dir', 'auto'\)/.test(page.body), 'and each value carries dir="auto"');
        a.ok(/-webkit-line-clamp/.test(page.body), 'a long value is clamped');
        a.ok(/paramsHash/.test(page.body), 'the hash the approval is bound to is shown under the list');
        a.ok(/status: \{ pending:/.test(page.body), 'the status is a word, not a raw code');
        a.ok(/مستنية قرارك/.test(page.body), 'and it is in Arabic on the Arabic page too');

        // The queue route computes the hash the kernel signs over, so the page can show it.
        const queueFile = path.join(ws, 'queue.json');
        const params = { to: 'demo@example.com', subject: 'ملخص', body: 'نص عربي طويل' };
        fs.writeFileSync(queueFile, JSON.stringify({
          items: [{
            id: 'q-test1', capability: 'morning-summary', status: 'pending', request: 'r',
            createdAt: '2026-12-16T19:05:00.000Z',
            steps: [{ action: 'email.send', riskLevel: 'R3', approvalKind: 'EXPLICIT', params }]
          }]
        }));
        const out = await request(base + '/api/queue', { headers: { 'x-horus-token': ui.token } });
        a.equal(out.json.items.length, 1, 'the item is read back');
        const expected = require('../src/canonical');
        a.equal(out.json.items[0].steps[0].paramsHash,
          expected.sha256(expected.canonical(params)),
          'the hash is the one the kernel will compare, computed with the same canonical form');
      } finally {
        await ui.close();
      }
    }
  },
  {
    name: 'UI - the server holds no tool handler and no route that clears the chain',
    fn: async () => {
      const source = fs.readFileSync(path.join(ROOT, 'agent', 'ui-server.js'), 'utf8');
      a.ok(!/require\(['"]\.\/tools['"]\)/.test(source), 'it does not import the tools module');
      a.ok(!/handler\(/.test(source), 'it never calls a handler');
      a.ok(!/api\/clear/.test(source), 'there is no route that clears the chain: the gate for that lives in the agent, and a route here would be an ungated way to archive it');
      a.ok(/timingSafeEqual/.test(source), 'the token is compared in constant time');
      a.ok(/remoteAddress/.test(source), 'the peer is read from the connection, not from a header');
      a.ok(!/0\.0\.0\.0/.test(source), 'it does not bind on every interface');
    }
  }
];
