'use strict';
// Pricing: one file, one map from a service key to a price written as a decimal string, one
// version with an effective date, and a history of who changed what and when.
//
// Why a string and not a number. 0.1 + 0.2 in a double is 0.30000000000000004, and a price list
// that drifts by a hundredth of a unit is a price list nobody can reconcile. Every price here is
// parsed to integer minor units (BigInt) at its own scale, added at the coarsest scale in play,
// and printed back with the scale it was written with. A floating point number is refused rather
// than converted, because accepting one is how the drift gets in.
//
// Why R3. A price is money-facing, so changing one is the same class of act as sending mail in the
// user's name: it needs the owner and an explicit approval, and the change lands in the ledger with
// the old value, the new value, who approved it and when. A quote already given keeps the price it
// was quoted at: the version it was quoted from is recorded with it.
const storage = require('./storage');
const { RISK_TABLE } = require('../src/contracts');
const { t } = require('./i18n');

const SCALE_MAX = 6;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

// The seed for a workspace that has no price file yet. These are placeholder amounts for a
// prototype service list, not a published price list, and the file says so where a reader looks.
const DEFAULT_PRICING = {
  version: 1,
  effectiveFrom: '2026-12-01',
  note: 'placeholder amounts for a prototype service list; not a published price list',
  prices: {
    'web.search': '0.0010',
    'files.write': '0.0005',
    'email.send': '0.0040'
  },
  piMinAmount: null,
  piMinAmountNote: 'TODO: the minimum amount is not known yet. Put the real value here when it is; nothing in this build assumes one, and no code path reads it as a number.',
  history: []
};

function priceError(code, detail) {
  const err = new Error(code + (detail ? ': ' + detail : ''));
  err.code = code;
  return err;
}

// '19.99' -> { units: 1999n, scale: 2 }. The units are the digits as an integer, so nothing is
// ever held as a binary fraction.
function parseDecimal(input) {
  if (typeof input !== 'string') {
    throw priceError('PRICE_NOT_DECIMAL_STRING', 'a price is a decimal string, not ' + (typeof input));
  }
  const text = input.trim();
  if (!/^\d+(\.\d+)?$/.test(text)) throw priceError('PRICE_NOT_DECIMAL_STRING', JSON.stringify(input));
  const parts = text.split('.');
  const whole = parts[0];
  const frac = parts.length > 1 ? parts[1] : '';
  if (frac.length > SCALE_MAX) throw priceError('PRICE_SCALE_TOO_FINE', 'at most ' + SCALE_MAX + ' decimals');
  const units = BigInt(whole + frac);
  return { units, scale: frac.length };
}

function formatDecimal(parsed) {
  const units = parsed.units;
  const scale = parsed.scale || 0;
  if (scale === 0) return units.toString();
  const negative = units < 0n;
  const digits = (negative ? -units : units).toString().padStart(scale + 1, '0');
  const cut = digits.length - scale;
  return (negative ? '-' : '') + digits.slice(0, cut) + '.' + digits.slice(cut);
}

function addDecimal(prices) {
  const list = (prices || []).map(parseDecimal);
  if (list.length === 0) return '0';
  const scale = list.reduce((max, item) => Math.max(max, item.scale), 0);
  let total = 0n;
  for (const item of list) total += item.units * (10n ** BigInt(scale - item.scale));
  return formatDecimal({ units: total, scale });
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function createPricing(opts) {
  const options = opts || {};
  if (!options.file) throw new Error('createPricing: a file is required');
  const file = options.file;
  const ledger = options.ledger || null;
  const approval = options.approval || null;
  const userId = options.userId || 'user-wael';
  const now = options.now || (() => new Date());
  const riskLevel = options.riskLevel || 'R3';

  function stamp() {
    const at = now();
    return at instanceof Date ? at.toISOString() : new Date(at).toISOString();
  }

  function seed() {
    const doc = clone(DEFAULT_PRICING);
    storage.mkdirp(storage.dirname(file));
    storage.writeText(file, JSON.stringify(doc, null, 2) + '\n');
    return doc;
  }

  function load() {
    if (!storage.exists(file)) return seed();
    const raw = storage.readText(file);
    let doc;
    try {
      doc = JSON.parse(raw);
    } catch (err) {
      throw priceError('PRICE_FILE_UNREADABLE', 'the price file is not JSON: ' + String(err && err.message));
    }
    if (!doc || typeof doc !== 'object' || !doc.prices) throw priceError('PRICE_FILE_INVALID', 'the price file has no prices map');
    if (!Array.isArray(doc.history)) doc.history = [];
    return doc;
  }

  function save(doc) {
    storage.writeText(file, JSON.stringify(doc, null, 2) + '\n');
    return doc;
  }

  function record(type, data) {
    if (!ledger) return;
    ledger.append({ type, taskId: null, actor: 'agent:horus', data });
  }

  // The price a service had at a given moment: walk the history for that service in effective-date
  // order and take the last version that had taken effect by then.
  function priceAt(doc, service, at) {
    const day = String(at || '').slice(0, 10);
    const entries = doc.history.filter((entry) => entry.service === service);
    let price = entries.length > 0 ? entries[0].from : doc.prices[service];
    let version = entries.length > 0 ? Math.max(1, entries[0].version - 1) : doc.version;
    let effectiveFrom = entries.length > 0 ? entries[0].effectiveFrom : doc.effectiveFrom;
    for (const entry of entries) {
      if (!day || entry.effectiveFrom <= day) {
        price = entry.to;
        version = entry.version;
        effectiveFrom = entry.effectiveFrom;
      }
    }
    return { price, version, effectiveFrom };
  }

  // A quote is what a request is priced at, and it is recorded with the version it came from, so a
  // later price change cannot rewrite what an earlier request was charged.
  function quote(service, at) {
    const doc = load();
    if (!Object.prototype.hasOwnProperty.call(doc.prices, service)) {
      throw priceError('UNKNOWN_SERVICE', 'no price is configured for ' + service);
    }
    const priced = priceAt(doc, service, at);
    const quotedAt = stamp();
    record('pricing.quoted', {
      service,
      price: priced.price,
      version: priced.version,
      effectiveFrom: priced.effectiveFrom,
      forDate: at || null,
      quotedAt
    });
    return {
      service,
      price: priced.price,
      version: priced.version,
      effectiveFrom: priced.effectiveFrom,
      forDate: at || null,
      quotedAt
    };
  }

  async function changePrice(input) {
    const req = input || {};
    const lang = req.lang === 'ar' ? 'ar' : 'en';
    const authority = req.authority || {};
    const service = String(req.service || '');
    const doc = load();
    const denied = (code, detail) => {
      record('pricing.change_denied', {
        service: service || null, code, detail: detail || null,
        by: { kind: authority.kind || null, userId: authority.userId || null }, at: stamp()
      });
      return { ok: false, code, detail: detail || null };
    };

    if (authority.kind !== 'human' || authority.userId !== userId) {
      return denied('NOT_OWNER', 'only the owner can change a price');
    }
    if (!Object.prototype.hasOwnProperty.call(doc.prices, service)) {
      return denied('UNKNOWN_SERVICE', 'no price is configured for ' + service);
    }
    let parsed;
    try {
      parsed = parseDecimal(req.price);
    } catch (err) {
      return denied(err.code || 'PRICE_NOT_DECIMAL_STRING', String(err.message));
    }
    const nextPrice = formatDecimal(parsed);
    const effectiveFrom = String(req.effectiveFrom || stamp().slice(0, 10));
    if (!DATE_RE.test(effectiveFrom)) return denied('EFFECTIVE_DATE_INVALID', 'expected yyyy-mm-dd');
    if (!RISK_TABLE[riskLevel] || RISK_TABLE[riskLevel].approval !== 'EXPLICIT') {
      return denied('RISK_TABLE_INVALID', 'a price change must sit at a level whose approval is EXPLICIT');
    }

    const previous = doc.prices[service];
    // R3 means a person says yes. With no channel to ask, there is nobody to say it, and the old
    // path quietly changed the price and then wrote approvalKind EXPLICIT into the ledger: a record
    // of an approval that never happened.
    if (!approval || typeof approval.ask !== 'function') {
      return denied('APPROVAL_UNAVAILABLE', 'a price change is R3: it needs an approval channel and none is configured');
    }
    {
      const lines = [
        '',
        t(lang, 'pricing_change_heading'),
        t(lang, 'pricing_change_line', { service, from: previous, to: nextPrice, from_date: doc.effectiveFrom, date: effectiveFrom }),
        t(lang, 'pricing_change_note')
      ];
      const yes = await approval.ask({
        lines,
        prompt: t(lang, 'gate_prompt'),
        action: 'pricing.change',
        riskLevel
      });
      if (!yes) return denied('REFUSED', 'the owner did not approve the change');
    }

    const version = doc.version + 1;
    const at = stamp();
    // The approval was asked about a specific from -> to. If the file moved while the person was
    // answering, the answer is about a price that is no longer there, and applying it would drop
    // whatever the other writer just did. The whole write happens under the price file's lock, and
    // the file is re-read inside it.
    let outcome = null;
    storage.withLock(file + '.lock', () => {
      let fresh;
      try {
        fresh = load();
      } catch (err) {
        outcome = { ok: false, code: err.code || 'PRICE_FILE_UNREADABLE', detail: String(err.message) };
        return;
      }
      if (fresh.version !== doc.version || fresh.prices[service] !== previous) {
        outcome = { ok: false, code: 'PRICE_CHANGED_UNDERNEATH', detail: 'the price file changed while the approval was being asked' };
        try {
          record('pricing.change_denied', {
            service, code: 'PRICE_CHANGED_UNDERNEATH', detail: 'the price file changed while the approval was being asked',
            by: { kind: authority.kind, userId: authority.userId }, at: stamp()
          });
        } catch (err) { /* the refusal stands even when it cannot be recorded */ }
        return;
      }
      const next = JSON.parse(JSON.stringify(fresh));
      next.prices[service] = nextPrice;
      next.version = version;
      next.effectiveFrom = effectiveFrom;
      next.history.push({
        version,
        service,
        from: previous,
        to: nextPrice,
        effectiveFrom,
        at,
        by: { kind: authority.kind, userId: authority.userId }
      });
      storage.writeTextAtomic(file, JSON.stringify(next, null, 2) + '\n');
      try {
        // Recorded after the write, and put back if the record cannot be made: a price that moved
        // with nothing in the chain saying why is the thing this project exists to prevent.
        record('pricing.changed', {
          service,
          oldValue: previous,
          newValue: nextPrice,
          effectiveFrom,
          version,
          at,
          riskLevel,
          approvalKind: RISK_TABLE[riskLevel].approval,
          approvedBy: { kind: authority.kind, userId: authority.userId }
        });
      } catch (err) {
        storage.writeTextAtomic(file, JSON.stringify(fresh, null, 2) + '\n');
        outcome = { ok: false, code: 'LEDGER_UNAVAILABLE', detail: 'the change was not recorded, so it was put back: ' + String(err && err.message ? err.message : err) };
        return;
      }
      outcome = { ok: true, version, previous, price: nextPrice, effectiveFrom };
    });
    return outcome;
  }

  return { file, load, save, quote, changePrice, priceAt: (service, at) => priceAt(load(), service, at) };
}

module.exports = { createPricing, parseDecimal, formatDecimal, addDecimal, DEFAULT_PRICING, SCALE_MAX };
