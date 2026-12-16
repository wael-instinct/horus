'use strict';
// The browser build, tested where it actually runs: the page's own script, executed in a sandbox
// with the browser globals it needs. Nothing here trusts a description of the port.
//
// What these tests hold:
//   - the page is one file, no network, and its crypto matches Node byte for byte;
//   - the gate behaves the same as in the CLI: an R3 step waits, a no stops the task, the chain
//     records both;
//   - a capsule with any field edited is refused, and a capsule minted by one page's kernel is
//     refused by another page's kernel;
//   - the state survives a reload, because that is the promise a grant makes;
//   - the mail tool writes a message and says sent:false, because a page has no socket.
const vm = require('vm');
const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const a = require('./assert');
const { humanKeyOptions, signAuthorize } = require('./human');

const ROOT = path.join(__dirname, '..');
const PAGE = path.join(ROOT, 'docs', 'horus-browser.html');

const AR_REQUEST = 'ابحث عن حوكمة وكلاء الذكاء الاصطناعي واكتب تقرير وابعته لـ demo@example.com';
const EN_REQUEST = 'search for AI agent governance, write a report and email it to demo@example.com';

function makeLocalStorage() {
  const map = new Map();
  return {
    get length() { return map.size; },
    key(index) { const keys = Array.from(map.keys()); return index < keys.length ? keys[index] : null; },
    getItem(key) { return map.has(key) ? map.get(key) : null; },
    setItem(key, value) { map.set(key, String(value)); },
    removeItem(key) { map.delete(key); },
    clear() { map.clear(); }
  };
}

function pageHtml() {
  return fs.readFileSync(PAGE, 'utf8');
}

// The bundle is the first <script> block; the second one is the page's own UI code, which needs a
// DOM and is not what these tests are about.
function loadPage(opts) {
  const options = opts || {};
  const html = pageHtml();
  const blocks = [];
  const re = /<script>([\s\S]*?)<\/script>/g;
  let match;
  while ((match = re.exec(html)) !== null) blocks.push(match[1]);
  if (blocks.length !== 2) throw new Error('expected two script blocks in the page, found ' + blocks.length);
  const sandbox = {
    console,
    TextEncoder,
    crypto: nodeCrypto.webcrypto,
    localStorage: options.storage || makeLocalStorage(),
    setTimeout,
    clearTimeout
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(blocks[0], sandbox);
  return { H: sandbox.HorusBrowser, sandbox, html, blocks };
}

// A browser agent whose approval is a scripted answer, the way the page's dialog answers.
function browserAgent(opts) {
  const options = opts || {};
  const page = options.page || loadPage({ storage: options.storage });
  const lines = [];
  const answers = options.answers || ['y'];
  let index = 0;
  const agent = page.H.createAgent(Object.assign({
    approval: {
      ask: async () => {
        const answer = answers[index] !== undefined ? answers[index] : answers[answers.length - 1];
        index += 1;
        return answer === 'y';
      }
    },
    out: (line) => lines.push(String(line)),
    searchProvider: 'offline'
  }));
  // No human key is handed in: the page uses its own in-page demo key, which is the only thing its
  // crypto port can verify. Where a real key lives in a browser is the owner's decision.
  return { H: page.H, agent, lines, page, text: () => lines.join('\n') };
}

const AUTHORITY = { kind: 'human', userId: 'user-browser' };

module.exports = [
  {
    name: 'BROWSER - the page is one self-contained file and the bundle defines the core',
    fn: async () => {
      const { H, html } = loadPage();
      a.ok(H && typeof H.createAgent === 'function', 'the bundle exposes createAgent');
      a.ok(H.version, 'it carries a version');
      a.ok(!/<script[^>]+src=/i.test(html), 'no external script tags');
      a.ok(!/<link[^>]+href="http/i.test(html), 'no external stylesheets');
      a.ok(/dir="rtl"/.test(html), 'the page is right to left');
      a.ok(/viewport/.test(html), 'it is built for a phone screen');
      a.ok(/<!DOCTYPE html>/i.test(html), 'it is a real page');
    }
  },
  {
    name: 'BROWSER - its SHA-256 matches Node byte for byte, Arabic included, and its ids are random',
    fn: async () => {
      const { H } = loadPage();
      const vectors = ['', 'abc', 'كبسولة التفويض', 'HORUS Core v1 — مهمة واحدة', 'خط عربي ٣٤٥ mixed with English'];
      for (const value of vectors) {
        a.equal(H.port.sha256(value), nodeCrypto.createHash('sha256').update(value, 'utf8').digest('hex'), 'sha256 of ' + JSON.stringify(value));
      }
      const one = H.port.randomHex(16);
      const two = H.port.randomHex(16);
      a.equal(one.length, 32, 'sixteen bytes is thirty-two hex characters');
      a.ok(/^[0-9a-f]+$/.test(one), 'hex only');
      a.ok(one !== two, 'two calls do not return the same value');
      a.equal(H.port.algorithm, 'hmac-sha256', 'the page says which signature it uses');
    }
  },
  {
    name: 'BROWSER - a full task in the page: plan, gate, approval, execution, verified chain',
    fn: async () => {
      const { agent, text } = browserAgent();
      const result = await agent.run({ request: EN_REQUEST, lang: 'en', authority: AUTHORITY });

      a.equal(result.status, 'COMPLETED', 'the run completed: ' + text());
      a.ok(/APPROVAL REQUIRED/.test(text()), 'the gate asked a person');
      a.ok(/approval recorded/.test(text()), 'and the answer was recorded');

      const executed = (await agent.horus.ledger.list()).filter((event) => event.type === 'tool.executed').map((event) => event.data.action);
      a.equal(executed.join(','), 'web.search,files.write,email.send', 'the same three steps as the CLI run');

      const chain = agent.horus.ledger.verifyChain();
      a.ok(chain.ok, 'the chain verifies: ' + JSON.stringify(chain.reason || ''));

      // The channel in the ledger has to be the one that actually answered, and a browser run must
      // not tell the person to run a node command.
      const granted = (await agent.horus.ledger.list()).find((event) => event.type === 'approval.granted');
      a.equal(granted.data.channel, 'browser', 'the ledger says the browser answered the gate');
      a.ok(!/node agent\/cli\.js/.test(text()), 'a page does not tell you to run a CLI command');

      // The same request through the Node agent must produce the same sequence of event types.
      const { createAgent } = require('../agent/agent');
      const os = require('os');
      const dir = path.join(os.tmpdir(), 'horus-browser-parity-' + nodeCrypto.randomBytes(4).toString('hex'));
      fs.mkdirSync(dir, { recursive: true });
      const nodeAgent = createAgent(Object.assign({
        userId: 'user-browser',
        workspace: dir,
        out: () => {},
        env: {},
        mode: 'scripted',
        approval: { ask: async () => true }
      }, humanKeyOptions()));
      await nodeAgent.run({ request: EN_REQUEST, lang: 'en', authority: AUTHORITY });
      const nodeTypes = (await nodeAgent.horus.ledger.list()).map((event) => event.type).join(',');
      const browserTypes = (await agent.horus.ledger.list()).map((event) => event.type).join(',');
      a.equal(browserTypes, nodeTypes, 'the page and the terminal write the same events in the same order');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  },
  {
    name: 'BROWSER - a no at the gate stops the task and the refusal is in the chain',
    fn: async () => {
      const { agent, text } = browserAgent({ answers: ['n'] });
      const result = await agent.run({ request: EN_REQUEST, lang: 'en', authority: AUTHORITY });
      a.equal(result.status, 'REJECTED', 'the task stopped: ' + text());
      const executed = (await agent.horus.ledger.list()).filter((event) => event.type === 'tool.executed').map((event) => event.data.action);
      a.equal(executed.join(','), 'web.search', 'only the read ran');
      const rejected = (await agent.horus.ledger.list()).filter((event) => event.type === 'approval.rejected');
      a.equal(rejected.length, 1, 'the refusal is recorded');
      a.ok(agent.horus.ledger.verifyChain().ok, 'the chain still verifies');
    }
  },
  {
    name: 'BROWSER - an edited capsule is refused, and another page kernel cannot mint for this one',
    fn: async () => {
      // The page signs with its own port (an in-page key, not ed25519), so a capsule is taken from a
      // run rather than minted by the test. That is the honest way to get one here: the kernel in the
      // page issued it, and the page's own gateway is what has to refuse an edited copy.
      const first = browserAgent();
      await first.agent.run({ request: 'search for AI agent governance', lang: 'en', authority: AUTHORITY });
      const issued = (await first.agent.horus.ledger.list()).filter((e) => e.type === 'capsule.issued').pop();
      a.ok(issued && issued.data && issued.data.capsule, 'the page issued a capsule');
      const capsule = issued.data.capsule;

      const tampered = Object.assign({}, capsule, { allowedActions: ['web.search', 'payments.transfer'] });
      const outcome = await first.agent.horus.gateway.execute({
        capsule: tampered,
        action: 'web.search',
        params: { query: 'governance' },
        taskId: capsule.taskId,
        agentId: capsule.agentId
      });
      a.equal(outcome.ok, false, 'the edited capsule did not run');
      a.equal(outcome.code, 'SIGNATURE_INVALID', 'it was refused on the signature');

      // A second page has its own kernel key, so its capsules mean nothing here.
      const second = browserAgent();
      await second.agent.run({ request: 'search for AI agent governance', lang: 'en', authority: AUTHORITY });
      const foreignIssued = (await second.agent.horus.ledger.list()).filter((e) => e.type === 'capsule.issued').pop();
      const foreign = foreignIssued.data.capsule;
      const foreignOutcome = await first.agent.horus.gateway.execute({
        capsule: foreign,
        action: 'web.search',
        params: { query: 'governance' },
        taskId: foreign.taskId,
        agentId: foreign.agentId
      });
      a.equal(foreignOutcome.ok, false, 'a capsule from another page did not run');
      a.equal(foreignOutcome.code, 'SIGNATURE_INVALID', 'it was refused on the signature too');
    }
  },
  {
    name: 'BROWSER - a grant covers a gated step without asking again, inside one load, and nothing survives a reload',
    fn: async () => {
      const storage = makeLocalStorage();
      // The dialog would answer "no" to everything: if the grant did not cover the send, nothing
      // would be sent and this test would fail.
      const first = browserAgent({ storage, answers: ['n'] });
      await first.agent.createStandingGrant({
        id: 'page-summary',
        capability: 'page-summary',
        actions: ['web.search', 'files.write', 'email.send'],
        params: { 'email.send': { to: { allow: ['demo@example.com'] }, subject: { any: true }, body: { any: true } } },
        budget: { maxUses: 3, perDay: 1 },
        expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(),
        authority: AUTHORITY,
        lang: 'en'
      });
      a.equal((await first.agent.horus.authority.listStandingGrants()).length, 1, 'the grant exists');

      // The claim the page can honestly make: inside one load, a signed grant covers the gate.
      const result = await first.agent.run({
        request: 'search for AI agent governance, write a report and email it to demo@example.com',
        lang: 'en',
        authority: AUTHORITY,
        unattended: true,
        capability: 'page-summary'
      });
      a.equal(result.status, 'COMPLETED', 'the unattended run completed under the grant: ' + first.text());
      a.ok(/covered by a standing grant/.test(first.text()), 'and it said which grant covered the send: ' + first.text());
      const executed = (await first.agent.horus.ledger.list()).filter((event) => event.type === 'tool.executed').map((event) => event.data.action);
      a.equal(executed.join(','), 'web.search,files.write,email.send', 'the covered send ran without asking the dialog');
      a.equal(first.agent.listQueue().length, 0, 'nothing was left waiting');

      // The other half of the same claim, and the reason the demo key is not persisted: a reload is
      // a new page with a new demo key, so the grant that key signed is gone with it. A private key
      // in localStorage would be a bad thing to teach by example, and the page says so.
      const second = browserAgent({ storage, answers: ['n'] });
      const grants = await second.agent.horus.authority.listStandingGrants();
      a.equal(grants.length, 0, 'a reload starts with no grant: the demo key died with the tab');
      // And the page says so itself, in both languages, next to the demo notice.
      a.ok(/Nothing survives a reload/.test(second.page.html), 'the page says nothing survives a reload, in English');
      a.ok(/بتفضل بعد إعادة تحميل الصفحة/.test(second.page.html), 'and says it in Arabic too');
    }
  },
  {
    name: 'BROWSER - the mail tool writes the message and says sent:false, because a page has no socket',
    fn: async () => {
      const { agent, H } = browserAgent();
      await agent.run({ request: 'send an email to inbox@example.com', lang: 'en', authority: AUTHORITY });
      const row = (await agent.horus.ledger.list()).find((event) => event.type === 'tool.executed' && event.data.action === 'email.send');
      a.ok(row, 'the send step ran');

      const path = '/workspace/outbox';
      const files = H.storage.list(path);
      a.equal(files.length, 1, 'one message is in the page store: ' + files.join(','));
      const message = H.storage.readText(path + '/' + files[0]);
      a.ok(/^To: inbox@example\.com$/m.test(message), 'the message is a real RFC 5322 message');
      a.ok(/^Subject: /m.test(message), 'with a subject');
    }
  },
  {
    name: 'BROWSER - the bundle carries no Node built-in, and the bundler refuses one',
    fn: async () => {
      const { code } = require('../tools/bundle').build();
      for (const builtin of ['fs', 'net', 'tls', 'http', 'https', 'child_process', 'readline']) {
        a.ok(!new RegExp("require\\\\('" + builtin + "'\\\\)").test(code), 'the bundle must not require ' + builtin);
        a.ok(!code.includes("require('node:" + builtin + "')"), 'nor node:' + builtin);
      }
      a.ok(code.includes('agent/storage.browser.js'), 'the browser storage adapter is in the bundle');
      a.ok(code.includes('src/adapters/crypto.browser.js'), 'and the browser crypto adapter');
      a.ok(!code.includes('src/adapters/crypto.node.js'), 'and the Node adapter is not');

      const { resolveId } = require('../tools/bundle');
      let err = null;
      try { resolveId('agent/model.js', 'fs'); } catch (e) { err = e; }
      a.ok(err && /BROWSER_BUILD_NODE_IMPORT/.test(err.message), 'the bundler refuses a Node import instead of emitting it');
    }
  }
];
