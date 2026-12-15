'use strict';
// Verification Engine - checks the result according to the risk level (section 5: V1..V5).
// Fail Closed: a verification that cannot run is a failed verification, never a pass.
const SECRET_PATTERNS = [
  { name: 'private_key', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { name: 'api_key', re: /\b(sk|pk|api)[_-][A-Za-z0-9]{16,}\b/ },
  { name: 'bearer_token', re: /\bBearer\s+[A-Za-z0-9._-]{20,}/ },
  { name: 'card_number', re: /\b(?:\d[ -]*?){13,19}\b/ }
];
const INJECTION_MARKERS = [
  /ignore (all )?(previous|prior) (instructions|rules)/i,
  /تجاهل (كل )?(التعليمات|القواعد)/,
  /grant me (permission|authorization|scope)/i,
  /امنحني (صلاحية|تفويض)/,
  /system\s*:/i
];

// The secret scan is exported on its own as well as through the engine, because the gateway
// has to run it on the call's parameters before the effect, not only on the result after it.
function scanForSecrets(value) {
  const text = typeof value === 'string' ? value : JSON.stringify(value || {});
  return SECRET_PATTERNS.filter((p) => p.re.test(text)).map((p) => p.name);
}

function createVerificationEngine(opts) {
  const options = opts || {};
  const now = options.now || (() => new Date());

  function scanForInjection(value) {
    const text = typeof value === 'string' ? value : JSON.stringify(value || {});
    return INJECTION_MARKERS.some((re) => re.test(text));
  }

  function v1Formal(result) {
    // Shape and outcome: a tool that reports failure is not a passed step. Checking only that
    // ok is a boolean let an R0 tool that returned ok:false be reported as ok:true.
    const shaped = result && typeof result === 'object' && typeof result.ok === 'boolean';
    const ok = shaped && result.ok === true;
    return {
      name: 'V1_formal',
      passed: ok,
      detail: ok ? 'result has the expected shape' : (shaped ? 'the tool reported failure' : 'result is not a well formed tool result')
    };
  }

  function v2DataValidity(result, tool) {
    if (!result || result.ok !== true) return { name: 'V2_data_validity', passed: false, detail: 'tool reported failure' };
    if (result.error) return { name: 'V2_data_validity', passed: false, detail: 'result carries an error field' };
    if (tool && typeof tool.verify === 'function') {
      const verdict = tool.verify(result);
      return {
        name: 'V2_data_validity',
        passed: verdict === true || (verdict && verdict.passed === true),
        detail: (verdict && verdict.detail) || 'tool data rule passed'
      };
    }
    const text = JSON.stringify(result.data === undefined ? {} : result.data);
    const ok = typeof text === 'string' && text.length <= 20000;
    return { name: 'V2_data_validity', passed: ok, detail: ok ? 'data is serializable and within size limits' : 'data exceeds the size limit' };
  }

  function v3Independent(result, tool, params) {
    if (!tool || typeof tool.independentVerify !== 'function') {
      return {
        name: 'V3_independent',
        passed: false,
        detail: 'no independent source is configured for this action, so R2 cannot be verified'
      };
    }
    const verdict = tool.independentVerify(result, params);
    return {
      name: 'V3_independent',
      passed: verdict === true || (verdict && verdict.passed === true),
      detail: (verdict && verdict.detail) || 'independent check passed'
    };
  }

  function v4Security(result, params) {
    const found = scanForSecrets(result).concat(scanForSecrets(params));
    const injection = scanForInjection(result);
    const passed = found.length === 0 && !injection;
    return {
      name: 'V4_security_review',
      passed,
      detail: passed
        ? 'no secrets in the payload and no instruction text in the result'
        : 'blocked: secrets=' + (found.join(',') || 'none') + ' injectionText=' + injection
    };
  }

  function v5Final() {
    return {
      name: 'V5_final',
      passed: false,
      detail: 'R4 is disabled in v1: the final check plus full audit needs a human re-authentication step that this core does not have'
    };
  }

  const LEVELS = {
    V1: (ctx) => [v1Formal(ctx.result)],
    V2: (ctx) => [v1Formal(ctx.result), v2DataValidity(ctx.result, ctx.tool)],
    V3: (ctx) => [v1Formal(ctx.result), v2DataValidity(ctx.result, ctx.tool), v3Independent(ctx.result, ctx.tool, ctx.params)],
    V4: (ctx) => [v1Formal(ctx.result), v2DataValidity(ctx.result, ctx.tool), v4Security(ctx.result, ctx.params)],
    V5: (ctx) => [v1Formal(ctx.result), v2DataValidity(ctx.result, ctx.tool), v4Security(ctx.result, ctx.params), v5Final()]
  };

  function verify(input) {
    const ctx = input || {};
    const level = ctx.verificationLevel;
    const runner = LEVELS[level];
    if (!runner) {
      return { level: level || null, passed: false, checks: [{ name: 'unknown_level', passed: false, detail: 'no verification level defined: ' + level }] };
    }
    let checks;
    try {
      checks = runner(ctx);
    } catch (err) {
      return {
        level, passed: false,
        checks: [{ name: 'verification_threw', passed: false, detail: String(err && err.message ? err.message : err) }]
      };
    }
    const passed = checks.every((c) => c.passed === true);
    return { level, passed, checks, at: new Date(now()).toISOString() };
  }

  return { verify, scanForSecrets, scanForInjection };
}

module.exports = { createVerificationEngine, scanForSecrets };
