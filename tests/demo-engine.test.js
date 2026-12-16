'use strict';
// The phone demo must not be a picture of a pipeline. These tests run the demo's own engine
// (the first <script> block inside demo/horus-demo.html) in a sandbox and check it behaves
// like the core: same crypto, same refusals, same chain.
const vm = require('vm');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const a = require('./assert');
const { signRevokeCapsule } = require('./human');

function loadEngine() {
  const html = fs.readFileSync(path.join(__dirname, '..', 'demo', 'horus-demo.html'), 'utf8');
  const blocks = [];
  const re = /<script>([\s\S]*?)<\/script>/g;
  let match;
  while ((match = re.exec(html)) !== null) blocks.push(match[1]);
  if (blocks.length !== 2) throw new Error('expected two script blocks in the demo, found ' + blocks.length);
  const sandbox = { module: { exports: {} }, console: console };
  vm.createContext(sandbox);
  vm.runInContext(blocks[0], sandbox);
  return { engine: sandbox.module.exports, blocks, html };
}

const STEPS = [
  { action: 'web.search', risk: 'R0', params: { query: 'سوق' } },
  { action: 'email.send', risk: 'R3', params: { to: 'a@b.c', subject: 's', body: 'b' } }
];
const APPROVALS = [{ id: 'apr-1', action: 'email.send', riskLevel: 'R3', kind: 'EXPLICIT', approvedBy: { kind: 'human' } }];

function build() {
  const { engine } = loadEngine();
  const ledger = engine.createLedger();
  const kernel = engine.createKernel({});
  const gateway = engine.createGateway({ kernel: kernel, ledger: ledger, now: () => Date.now() });
  return { H: engine, ledger, kernel, gateway };
}

module.exports = [
  {
    name: 'DEMO-ENGINE - its SHA-256 and HMAC-SHA256 match Node exactly (including Arabic text)',
    fn: async () => {
      const { H } = build();
      const vectors = ['', 'abc', 'كبسولة التفويض', 'HORUS Core v1 — مهمة واحدة'];
      for (const v of vectors) {
        a.equal(H.sha256Hex(v), crypto.createHash('sha256').update(v, 'utf8').digest('hex'), 'sha256 of ' + JSON.stringify(v));
        a.equal(H.hmacHex('demo-key', v), crypto.createHmac('sha256', 'demo-key').update(v, 'utf8').digest('hex'), 'hmac of ' + JSON.stringify(v));
      }
    }
  },
  {
    name: 'DEMO-ENGINE - a capsule is not issued without the approval, and R4 is refused',
    fn: async () => {
      const { H, kernel } = build();
      let err = null;
      try { kernel.issue({ taskId: 't', agentId: 'a', userId: 'u', steps: STEPS, now: Date.now() }); } catch (e) { err = e; }
      a.ok(err && err.code === 'APPROVAL_REQUIRED', 'refused without the R3 approval');

      let err2 = null;
      try {
        kernel.issue({ taskId: 't', agentId: 'a', userId: 'u', now: Date.now(), steps: [{ action: 'payments.transfer', risk: 'R4', params: { amount: 1 } }] });
      } catch (e) { err2 = e; }
      a.ok(err2 && err2.code === 'R4_DISABLED', 'R4 refused by decision');

      const capsule = kernel.issue({ taskId: 't', agentId: 'a', userId: 'u', steps: STEPS, approvals: APPROVALS, now: Date.now() });
      a.equal(capsule.riskLevel, 'R3');
      a.equal(capsule.allowedActions.join(','), 'web.search,email.send');
      a.equal(kernel.verify(capsule), true);
    }
  },
  {
    name: 'DEMO-ENGINE - the gateway refuses a tampered, expired, revoked, out-of-scope or exhausted capsule',
    fn: async () => {
      const { H, kernel, gateway } = build();
      const now = Date.now();
      const capsule = kernel.issue({ taskId: 't', agentId: 'a', userId: 'u', steps: STEPS, approvals: APPROVALS, now: now });

      const tampered = JSON.parse(JSON.stringify(capsule));
      tampered.allowedActions.push('payments.transfer');
      a.equal(gateway.execute({ capsule: tampered, action: 'payments.transfer', params: { amount: 5, to: 'x' }, idemKey: 'k0' }).code, 'SIGNATURE_INVALID');

      a.equal(gateway.execute({ capsule: capsule, action: 'web.search', params: { query: 'غير مسموح' }, idemKey: 'k1' }).code, 'SCOPE_VIOLATION');
      a.equal(gateway.execute({ capsule: capsule, action: 'secrets.read', params: { name: 'x' }, idemKey: 'k2' }).code, 'ACTION_NOT_ALLOWED');

      const ok = gateway.execute({ capsule: capsule, action: 'web.search', params: { query: 'سوق' }, idemKey: 'k3' });
      a.equal(ok.ok, true);
      const replay = gateway.execute({ capsule: capsule, action: 'web.search', params: { query: 'سوق' }, idemKey: 'k3' });
      a.equal(replay.replayed, true, 'same idempotency key does not run twice');

      const expired = kernel.issue({ taskId: 't2', agentId: 'a', userId: 'u', steps: STEPS, approvals: APPROVALS, now: now - 10 * 60 * 1000, ttlMs: 5 * 60 * 1000 });
      a.equal(gateway.execute({ capsule: expired, action: 'web.search', params: { query: 'سوق' }, idemKey: 'k4' }).code, 'CAPSULE_EXPIRED');

      const revoked = kernel.issue({ taskId: 't3', agentId: 'a', userId: 'u', steps: STEPS, approvals: APPROVALS, now: now });
      signRevokeCapsule(kernel, revoked.id, 'المالك ألغاها');
      a.equal(gateway.execute({ capsule: revoked, action: 'web.search', params: { query: 'سوق' }, idemKey: 'k5' }).code, 'CAPSULE_REVOKED');

      const oneUse = kernel.issue({ taskId: 't4', agentId: 'a', userId: 'u', steps: STEPS, approvals: APPROVALS, now: now, maxUses: 1 });
      a.equal(gateway.execute({ capsule: oneUse, action: 'web.search', params: { query: 'سوق' }, idemKey: 'k6' }).ok, true);
      a.equal(gateway.execute({ capsule: oneUse, action: 'web.search', params: { query: 'سوق' }, idemKey: 'k7' }).code, 'MAX_USES_EXHAUSTED');
      a.ok(H.RISK_TABLE.R3);
    }
  },
  {
    name: 'DEMO-ENGINE - the ledger chain verifies, and one edited record breaks it',
    fn: async () => {
      const { H, kernel, gateway, ledger } = build();
      const capsule = kernel.issue({ taskId: 't', agentId: 'a', userId: 'u', steps: STEPS, approvals: APPROVALS, now: Date.now() });
      gateway.execute({ capsule: capsule, action: 'web.search', params: { query: 'سوق' }, idemKey: 'k1' });
      gateway.execute({ capsule: capsule, action: 'email.send', params: { to: 'a@b.c', subject: 's', body: 'b' }, idemKey: 'k2' });

      const events = ledger.list();
      a.ok(events.length >= 4);
      a.ok(H.verifyChain(events).ok, 'clean chain verifies');

      const copy = JSON.parse(JSON.stringify(events));
      copy[1].data = { forged: true };
      const broken = H.verifyChain(copy);
      a.equal(broken.ok, false);
      a.equal(broken.seq, copy[1].seq);
    }
  },
  {
    name: 'DEMO-ENGINE - the demo page is one self-contained file with no network calls',
    fn: async () => {
      const html = fs.readFileSync(path.join(__dirname, '..', 'demo', 'horus-demo.html'), 'utf8');
      a.ok(!/https?:\/\/[^\s"'<>]+\.(js|css|woff2?|png|jpg)/i.test(html), 'no remote assets');
      a.ok(!/\bfetch\s*\(/.test(html), 'no fetch call');
      a.ok(!/XMLHttpRequest/.test(html), 'no XHR');
      a.ok(html.includes('dir="rtl"'));
      a.ok(html.length > 20000, 'the file really contains the engine, not a placeholder');
      a.ok(!html.includes('__ENGINE__'), 'the engine was spliced in');
    }
  }
];
