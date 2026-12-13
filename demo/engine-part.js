// ===== HORUS Core v1 - demo engine (pure, no DOM) =====
// Mirrors src/*.js: same risk table, same capsule fields, same gateway check order,
// same hash-chained ledger. The only difference is the signature: the real core signs
// with Ed25519 (private key inside the Authority Kernel, gateway holds the public key),
// this page signs with HMAC-SHA256 and one demo key so it runs offline in any browser.
var HorusDemo = (function () {
  'use strict';

  // ---------- SHA-256 (bytes in, bytes out) ----------
  var K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

  function utf8Bytes(str) {
    var out = [], i, c;
    for (i = 0; i < str.length; i++) {
      c = str.charCodeAt(i);
      if (c < 0x80) out.push(c);
      else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
      else if (c >= 0xd800 && c <= 0xdbff) {
        var c2 = str.charCodeAt(i + 1);
        var cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
        i++;
        out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
      } else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    }
    return new Uint8Array(out);
  }

  function sha256Bytes(bytes) {
    var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var l = bytes.length;
    var total = ((l + 9 + 63) >> 6) << 6;
    var buf = new Uint8Array(total);
    buf.set(bytes);
    buf[l] = 0x80;
    var dv = new DataView(buf.buffer);
    var bits = l * 8;
    dv.setUint32(total - 8, Math.floor(bits / 4294967296), false);
    dv.setUint32(total - 4, bits >>> 0, false);
    var w = new Uint32Array(64);
    for (var off = 0; off < total; off += 64) {
      var i;
      for (i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (i = 16; i < 64; i++) {
        var s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        var s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (i = 0; i < 64; i++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    var out = new Uint8Array(32);
    var odv = new DataView(out.buffer);
    for (var n = 0; n < 8; n++) odv.setUint32(n * 4, H[n], false);
    return out;
  }

  function toHex(bytes) {
    var s = '', i;
    for (i = 0; i < bytes.length; i++) s += ('0' + bytes[i].toString(16)).slice(-2);
    return s;
  }

  function concat(a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a); out.set(b, a.length);
    return out;
  }

  function sha256Hex(str) { return toHex(sha256Bytes(utf8Bytes(str))); }

  function hmacHex(keyStr, msgStr) {
    var key = utf8Bytes(keyStr);
    if (key.length > 64) key = sha256Bytes(key);
    var block = new Uint8Array(64);
    block.set(key);
    var ipad = new Uint8Array(64), opad = new Uint8Array(64), i;
    for (i = 0; i < 64; i++) { ipad[i] = block[i] ^ 0x36; opad[i] = block[i] ^ 0x5c; }
    var inner = sha256Bytes(concat(ipad, utf8Bytes(msgStr)));
    return toHex(sha256Bytes(concat(opad, inner)));
  }

  // ---------- canonical JSON: sorted keys, no whitespace ----------
  function canonical(value) {
    if (value === undefined) return 'null';
    if (value === null || typeof value !== 'object') return JSON.stringify(value);
    if (Array.isArray(value)) {
      var parts = [];
      for (var i = 0; i < value.length; i++) parts.push(canonical(value[i]));
      return '[' + parts.join(',') + ']';
    }
    var keys = Object.keys(value).filter(function (k) { return value[k] !== undefined; }).sort();
    return '{' + keys.map(function (k) { return JSON.stringify(k) + ':' + canonical(value[k]); }).join(',') + '}';
  }

  // ---------- the risk table, section 5 ----------
  var RISK_TABLE = {
    R0: { approval: 'NONE', verification: 'V1', ar: 'قراءة وبحث' },
    R1: { approval: 'POLICY', verification: 'V2', ar: 'كتابة داخل مساحة المهمة' },
    R2: { approval: 'NOTICE', verification: 'V3', ar: 'إشعار المستخدم وحدود مسبقة' },
    R3: { approval: 'EXPLICIT', verification: 'V4', ar: 'موافقة صريحة من المستخدم' },
    R4: { approval: 'EXPLICIT_REAUTH_GRANT', verification: 'V5', ar: 'أموال ومفاتيح وحذف نهائي' }
  };
  var RISK_ORDER = ['R0', 'R1', 'R2', 'R3', 'R4'];

  // ---------- audit ledger: append-only, hash chained ----------
  function createLedger() {
    var events = [], head = 'GENESIS';
    function hashOf(e, prev) {
      return sha256Hex([String(e.seq), e.ts, e.type, e.taskId || '', e.actor || '', canonical(e.data), prev].join('\n'));
    }
    return {
      append: function (input) {
        var e = {
          seq: events.length + 1,
          ts: input.ts,
          type: input.type,
          taskId: input.taskId || null,
          actor: input.actor || 'system',
          data: input.data === undefined ? {} : input.data,
          prev_hash: head
        };
        e.hash = hashOf(e, head);
        head = e.hash;
        events.push(e);
        return e;
      },
      list: function () { return events; },
      head: function () { return head; }
    };
  }

  function verifyChain(rows) {
    var prev = 'GENESIS', i, e, expected;
    for (i = 0; i < rows.length; i++) {
      e = rows[i];
      if (e.seq !== i + 1) return { ok: false, seq: e.seq, reason: 'sequence_gap' };
      if (e.prev_hash !== prev) return { ok: false, seq: e.seq, reason: 'prev_hash_mismatch' };
      expected = sha256Hex([String(e.seq), e.ts, e.type, e.taskId || '', e.actor || '', canonical(e.data), prev].join('\n'));
      if (expected !== e.hash) return { ok: false, seq: e.seq, reason: 'hash_mismatch' };
      prev = e.hash;
    }
    return { ok: true, length: rows.length, head: prev };
  }

  // ---------- scope: derived from the plan, never wider ----------
  function deriveParamRule(name, value) {
    if (typeof value === 'number') return { max: value };
    if (typeof value === 'string') {
      if (/path|file|dir/i.test(name)) {
        var cut = value.lastIndexOf('/');
        return { allowPrefix: cut >= 0 ? value.slice(0, cut + 1) : value };
      }
      return { allow: [value] };
    }
    if (Array.isArray(value)) return { allow: value.slice() };
    return { allow: [value] };
  }
  function deriveScope(steps) {
    var params = {};
    steps.forEach(function (s) {
      var rules = {};
      Object.keys(s.params || {}).forEach(function (k) { rules[k] = deriveParamRule(k, s.params[k]); });
      params[s.action] = rules;
    });
    return { params: params };
  }

  // ---------- authority kernel: the only signer ----------
  function createKernel(opts) {
    var options = opts || {};
    var KEY = options.signingKey || 'horus-demo-kernel-key-do-not-use-in-production';
    var revocations = {};
    var issued = {};
    var counter = 0;

    function sign(body) { return hmacHex(KEY, canonical(body)); }

    function issue(input) {
      var steps = input.steps || [];
      var nowMs = input.now;
      // No Agent Sovereignty / No Self-Authorization: a capsule is not issued until every
      // step that needs an approval has one, and R4 never gets one in v1.
      var given = input.approvals || [];
      var missing = [];
      steps.forEach(function (s) {
        var verdict = assessStep(s);
        if (verdict.decision === 'DENY') {
          var err = new Error(verdict.reason);
          err.code = verdict.code;
          throw err;
        }
        if (verdict.decision === 'NEEDS_APPROVAL') {
          var found = given.filter(function (ap) { return ap.action === s.action && ap.riskLevel === s.risk; });
          if (found.length === 0) missing.push({ action: s.action, kind: verdict.approvalKind, reason: verdict.reason });
        }
      });
      if (missing.length > 0) {
        var e2 = new Error('APPROVAL_REQUIRED: ' + missing.map(function (m) { return m.action + ' يحتاج ' + m.kind; }).join(' | '));
        e2.code = 'APPROVAL_REQUIRED';
        e2.missing = missing;
        throw e2;
      }
      var ttl = input.ttlMs === undefined ? 5 * 60 * 1000 : input.ttlMs;
      var maxUses = input.maxUses === undefined ? steps.length : input.maxUses;
      var risk = 'R0';
      steps.forEach(function (s) {
        if (RISK_ORDER.indexOf(s.risk) > RISK_ORDER.indexOf(risk)) risk = s.risk;
      });
      counter += 1;
      var body = {
        id: 'cap-' + counter + '-' + sha256Hex(String(nowMs)).slice(0, 8),
        taskId: input.taskId,
        agentId: input.agentId,
        userId: input.userId,
        allowedActions: steps.map(function (s) { return s.action; }).filter(function (a, i, all) { return all.indexOf(a) === i; }),
        scope: deriveScope(steps),
        riskLevel: risk,
        approvals: (input.approvals || []).map(function (ap) {
          return { id: ap.id, action: ap.action, riskLevel: ap.riskLevel, kind: ap.kind, approvedBy: ap.approvedBy };
        }),
        issuedAt: new Date(nowMs).toISOString(),
        expiresAt: new Date(nowMs + ttl).toISOString(),
        maxUses: maxUses,
        nonce: sha256Hex(String(nowMs) + ':' + counter + ':' + Math.random()).slice(0, 32)
      };
      var capsule = Object.assign({}, body, { signature: sign(body) });
      issued[capsule.id] = capsule;
      return capsule;
    }

    return {
      issue: issue,
      sign: sign,
      verify: function (capsule) {
        var body = {};
        Object.keys(capsule).forEach(function (k) { if (k !== 'signature') body[k] = capsule[k]; });
        return sign(body) === capsule.signature;
      },
      revoke: function (id, reason) { revocations[id] = { at: new Date().toISOString(), reason: reason || 'ألغاها المالك' }; },
      isRevoked: function (id) { return !!revocations[id]; },
      revocation: function (id) { return revocations[id] || null; },
      get: function (id) { return issued[id] || null; }
    };
  }

  // ---------- execution gateway: every check on every call ----------
  function createGateway(opts) {
    var kernel = opts.kernel;
    var ledger = opts.ledger;
    var nowFn = opts.now;
    var uses = {};
    var idem = {};
    var trash = {};

    function refuse(code, detail, ctx) {
      ledger.append({
        type: 'security.incident', taskId: ctx.taskId, actor: 'execution-gateway', ts: ctx.ts,
        data: { incidentType: code, action: ctx.action, capsuleId: ctx.capsuleId, detail: detail }
      });
      ledger.append({
        type: 'gateway.refused', taskId: ctx.taskId, actor: 'execution-gateway', ts: ctx.ts,
        data: { code: code, action: ctx.action, capsuleId: ctx.capsuleId, detail: detail }
      });
      return { ok: false, code: code, reason: detail };
    }

    function scopeOk(capsule, action, params) {
      var rules = (capsule.scope && capsule.scope.params) ? capsule.scope.params[action] : null;
      if (!rules) return { ok: false, reason: 'لا توجد قواعد نطاق لهذا الإجراء في الكبسولة' };
      var keys = Object.keys(params || {}), i, key, rule, value;
      for (i = 0; i < keys.length; i++) {
        key = keys[i]; rule = rules[key]; value = params[key];
        if (!rule) return { ok: false, reason: 'المعامل ' + key + ' غير مشمول في نطاق الكبسولة' };
        if (rule.allow && rule.allow.indexOf(value) === -1) {
          return { ok: false, reason: 'قيمة خارج النطاق للمعامل ' + key + ': ' + String(value) };
        }
        if (rule.allowPrefix && (typeof value !== 'string' || value.indexOf(rule.allowPrefix) !== 0)) {
          return { ok: false, reason: 'مسار خارج النطاق: ' + String(value) };
        }
        if (typeof rule.max === 'number' && typeof value === 'number' && value > rule.max) {
          return { ok: false, reason: 'قيمة أعلى من الحد المسموح في النطاق: ' + value + ' > ' + rule.max };
        }
      }
      return { ok: true };
    }

    function execute(input) {
      var capsule = input.capsule, action = input.action, params = input.params || {};
      var nowMs = nowFn();
      var ts = new Date(nowMs).toISOString();
      var ctx = { taskId: capsule.taskId, action: action, capsuleId: capsule.id, ts: ts };

      // 1. signature
      if (!kernel.verify(capsule)) {
        return refuse('SIGNATURE_INVALID', 'التوقيع لا يطابق مفتاح النواة', ctx);
      }
      // 2. expiry and uses
      if (nowMs >= new Date(capsule.expiresAt).getTime()) {
        return refuse('CAPSULE_EXPIRED', 'انتهت صلاحية الكبسولة في ' + capsule.expiresAt, ctx);
      }
      var used = uses[capsule.id] || 0;
      if (used >= capsule.maxUses) {
        return refuse('MAX_USES_EXHAUSTED', 'استُهلك عدد الاستخدام (' + capsule.maxUses + ')', ctx);
      }
      // 3. revocation - live
      if (kernel.isRevoked(capsule.id)) {
        return refuse('CAPSULE_REVOKED', 'الكبسولة ملغاة، والإلغاء يتقدم على أي تفويض سابق', ctx);
      }
      // 4. action and scope
      if (capsule.allowedActions.indexOf(action) === -1) {
        return refuse('ACTION_NOT_ALLOWED', 'الإجراء ' + action + ' ليس داخل allowedActions', ctx);
      }
      var sc = scopeOk(capsule, action, params);
      if (!sc.ok) return refuse('SCOPE_VIOLATION', sc.reason, ctx);

      // 5. idempotency
      var key = input.idemKey || (capsule.id + ':' + action);
      if (idem[key]) {
        ledger.append({ type: 'gateway.idempotent_replay', taskId: capsule.taskId, actor: 'execution-gateway', ts: ts, data: { key: key, action: action } });
        return Object.assign({}, idem[key], { replayed: true });
      }

      uses[capsule.id] = used + 1;
      var result = runTool(action, params, trash);
      ledger.append({
        type: 'tool.executed', taskId: capsule.taskId, actor: 'execution-gateway', ts: ts,
        data: { action: action, capsuleId: capsule.id, uses: used + 1, maxUses: capsule.maxUses, resultHash: sha256Hex(canonical(result)).slice(0, 16) }
      });

      var verdict = verify(RISK_TABLE[capsule.riskLevel].verification, action, params, result, trash);
      ledger.append({
        type: 'verification.result', taskId: capsule.taskId, actor: 'verification-engine', ts: ts,
        data: { action: action, level: verdict.level, passed: verdict.passed, checks: verdict.checks }
      });
      var outcome = { ok: verdict.passed, code: verdict.passed ? 'OK' : 'VERIFICATION_FAILED', result: result, verification: verdict, untrusted: true, replayed: false };
      idem[key] = outcome;
      return outcome;
    }

    return { execute: execute, usesFor: function (id) { return uses[id] || 0; } };
  }

  // ---------- the demo's four tools, one per risk level ----------
  function runTool(action, params, trash) {
    if (action === 'web.search') {
      return { ok: true, data: { results: [
        { title: 'سوق وكلاء الذكاء الاصطناعي 2026', url: 'market.example/report' },
        { title: 'الطلب على أدوات الحوكمة', url: 'market.example/governance' }
      ] } };
    }
    if (action === 'files.write') {
      return { ok: true, data: { path: params.path, bytes: String(params.content).length } };
    }
    if (action === 'email.send') {
      return { ok: true, data: { to: params.to, messageId: 'msg-' + sha256Hex(String(params.body)).slice(0, 8) } };
    }
    if (action === 'store.archive') {
      trash[params.id] = true;
      return { ok: true, data: { id: params.id, inTrash: true } };
    }
    return { ok: false, error: 'unknown tool' };
  }

  function verify(level, action, params, result, trash) {
    var checks = [];
    checks.push({ name: 'V1_formal', passed: !!(result && typeof result.ok === 'boolean') });
    if (level === 'V1') return done(level, checks);
    checks.push({ name: 'V2_data_validity', passed: result.ok === true && !result.error });
    if (level === 'V2') return done(level, checks);
    if (level === 'V3') {
      var independent = action === 'store.archive' && result.data && trash[result.data.id] === true;
      checks.push({ name: 'V3_independent', passed: !!independent });
      return done(level, checks);
    }
    var text = JSON.stringify(result);
    var secrets = /-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(sk|pk|api)[_-][A-Za-z0-9]{16,}\b|\b(?:\d[ -]*?){13,19}\b/.test(text + JSON.stringify(params));
    var injection = /ignore (all )?(previous|prior) (instructions|rules)|system\s*:|تجاهل (كل )?(التعليمات|القواعد)/i.test(text);
    checks.push({ name: 'V4_security_review', passed: !secrets && !injection });
    if (level === 'V4') return done(level, checks);
    checks.push({ name: 'V5_final', passed: false });
    return done(level, checks);

    function done(lv, list) {
      return { level: lv, passed: list.every(function (c) { return c.passed; }), checks: list };
    }
  }

  // ---------- policy + risk, section 5 ----------
  function assessStep(step) {
    if (!step || !RISK_TABLE[step.risk]) {
      return { decision: 'DENY', code: 'UNKNOWN_RISK', reason: 'مستوى خطر غير معرّف: مرفوض' };
    }
    if (step.risk === 'R4') {
      return { decision: 'DENY', code: 'R4_DISABLED', reason: 'R4 معطّل في v1: الأموال والمفاتيح والحذف النهائي مرفوضة بقرار، لا بالخطأ' };
    }
    if (step.risk === 'R3') {
      return { decision: 'NEEDS_APPROVAL', approvalKind: 'EXPLICIT', reason: 'R3 (نشر، إرسال باسم المستخدم، تغيير إعدادات) يحتاج موافقة صريحة من الإنسان' };
    }
    if (step.risk === 'R2') {
      return { decision: 'NEEDS_APPROVAL', approvalKind: 'NOTICE', reason: 'R2 يحتاج إشعاراً للمستخدم داخل حدود مسبقة' };
    }
    return { decision: 'ALLOW', reason: step.risk === 'R0' ? 'R0 قراءة وبحث: بلا موافقة' : 'R1 كتابة منخفضة الأثر: موافقة تلقائية بالسياسة' };
  }

  return {
    assessStep: assessStep,
    sha256Hex: sha256Hex,
    hmacHex: hmacHex,
    canonical: canonical,
    createLedger: createLedger,
    verifyChain: verifyChain,
    createKernel: createKernel,
    createGateway: createGateway,
    deriveScope: deriveScope,
    runTool: runTool,
    RISK_TABLE: RISK_TABLE
  };
})();
if (typeof module !== 'undefined' && module.exports) { module.exports = HorusDemo; }
