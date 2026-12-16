'use strict';
// Pricing, as a config file rather than arithmetic in the middle of a task.
//
// Three things these tests hold:
//   1. A price is a decimal string, never a floating point number, and adding prices is exact.
//   2. Every change is a new version with an effective date, and the old value, the new value, who
//      made the change and when are all in the ledger.
//   3. Changing a price is R3: it needs the owner and an explicit approval, exactly like sending
//      mail as the user. An existing quote keeps the price it was quoted at.
const a = require('./assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { createPricing, parseDecimal, addDecimal, formatDecimal } = require('../agent/pricing');
const { createScriptedApproval } = require('../agent/approval');
const { createAgentTools } = require('../agent/tools');
const { RISK_TABLE } = require('../src/contracts');
const { createLedger } = require('../src/ledger');

const AUTHORITY = { kind: 'human', userId: 'user-wael' };

function tempDir() {
  const dir = path.join(os.tmpdir(), 'horus-pricing-' + crypto.randomBytes(4).toString('hex'));
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function build(extra) {
  const dir = tempDir();
  const options = Object.assign({
    file: path.join(dir, 'pricing.json'),
    ledger: createLedger({ now: () => new Date('2026-12-14T10:00:00.000Z') }),
    approval: createScriptedApproval({ answers: ['y'] }),
    authority: AUTHORITY,
    userId: 'user-wael',
    lang: 'en',
    now: () => new Date('2026-12-14T10:00:00.000Z')
  }, extra || {});
  const pricing = createPricing(options);
  return { pricing, dir, options };
}

module.exports = [
  {
    name: 'PRICING - a price is a decimal string and adding them is exact',
    fn: async () => {
      a.equal(addDecimal(['0.1', '0.2']), '0.3', '0.1 + 0.2 is exactly 0.3, not 0.30000000000000004');
      a.equal(addDecimal(['19.99', '19.99', '19.99']), '59.97');
      a.equal(addDecimal(['1', '0.005']), '1.005', 'a different scale is handled without rounding');
      a.equal(addDecimal([]), '0');
      a.equal(formatDecimal(parseDecimal('7.50')), '7.50', 'the written form is kept');
      a.equal(parseDecimal('19.99').units, 1999n, 'the value is integer minor units, not a float');
    }
  },
  {
    name: 'PRICING - a floating point number is refused, not quietly converted',
    fn: async () => {
      a.throws(() => parseDecimal(19.99), /PRICE_NOT_DECIMAL_STRING/);
      a.throws(() => parseDecimal('1e5'), /PRICE_NOT_DECIMAL_STRING/);
      a.throws(() => parseDecimal('1,000'), /PRICE_NOT_DECIMAL_STRING/);
      a.throws(() => parseDecimal('0.1.2'), /PRICE_NOT_DECIMAL_STRING/);
      a.throws(() => parseDecimal('-1'), /PRICE_NOT_DECIMAL_STRING/);
      a.throws(() => parseDecimal(''), /PRICE_NOT_DECIMAL_STRING/);
    }
  },
  {
    name: 'PRICING - the file is one map of service to price, with a version and an effective date',
    fn: async () => {
      const { pricing, options } = build();
      const loaded = pricing.load();
      a.equal(loaded.version, 1);
      a.ok(/^\d{4}-\d{2}-\d{2}/.test(loaded.effectiveFrom), 'the version carries an effective date');
      a.equal(typeof loaded.prices['email.send'], 'string', 'a price is a string in the file');
      a.ok(fs.existsSync(options.file), 'the file exists after the first read');
      const onDisk = JSON.parse(fs.readFileSync(options.file, 'utf8'));
      a.equal(typeof onDisk.prices['email.send'], 'string');
      a.equal(onDisk.prices['email.send'], loaded.prices['email.send']);
    }
  },
  {
    name: 'PRICING - changing a price needs an explicit approval and writes old, new, who and when',
    fn: async () => {
      const { pricing, options } = build();
      const before = pricing.load();
      const result = await pricing.changePrice({
        service: 'email.send',
        price: '0.0150',
        effectiveFrom: '2027-01-01',
        authority: AUTHORITY
      });
      a.equal(result.ok, true, 'an approved change goes through');
      a.equal(result.version, 2, 'the version moved');
      const after = pricing.load();
      a.equal(after.prices['email.send'], '0.0150');
      a.equal(after.version, 2);
      a.equal(after.history.length, 1);
      const entry = after.history[0];
      a.equal(entry.service, 'email.send');
      a.equal(entry.from, before.prices['email.send']);
      a.equal(entry.to, '0.0150');
      a.equal(entry.effectiveFrom, '2027-01-01');
      a.equal(entry.by.userId, 'user-wael');
      a.ok(entry.at, 'the change carries a timestamp');

      const changes = (await options.ledger.list()).filter((e) => e.type === 'pricing.changed');
      a.equal(changes.length, 1, 'the change is in the ledger');
      a.equal(changes[0].data.oldValue, before.prices['email.send']);
      a.equal(changes[0].data.newValue, '0.0150');
      a.equal(changes[0].data.approvedBy.userId, 'user-wael');
      a.ok(changes[0].data.at, 'the ledger records when');
      a.equal(changes[0].data.riskLevel, 'R3');
    }
  },
  {
    name: 'PRICING - a price change is R3 in the risk table, and the registry carries the row',
    fn: async () => {
      const tools = createAgentTools({
        workspace: tempDir(),
        search: { search: async () => ({ engine: 'stub', results: [] }) },
        mailer: { configured: () => false, from: 'horus@localhost' }
      });
      const row = tools.registry.get('pricing.change');
      a.ok(row, 'the operation has a registry row, so the table has a level for it');
      a.equal(row.riskLevel, 'R3');
      a.equal(RISK_TABLE[row.riskLevel].approval, 'EXPLICIT', 'R3 means an explicit human approval');
      a.equal(typeof row.handler, 'undefined', 'the row carries no callable handler; only the gateway can run it');
      await a.rejects(() => tools.registry.execute('pricing.change', {}, null), 'SINGLE_ENFORCEMENT_POINT');
    }
  },
  {
    name: 'PRICING - a refused or non-owner change leaves the price alone and is recorded',
    fn: async () => {
      const refused = build({ approval: createScriptedApproval({ answers: ['n'] }) });
      const before = refused.pricing.load().prices['email.send'];
      const no = await refused.pricing.changePrice({ service: 'email.send', price: '0.9999', effectiveFrom: '2027-01-01', authority: AUTHORITY });
      a.equal(no.ok, false);
      a.equal(no.code, 'REFUSED');
      a.equal(refused.pricing.load().prices['email.send'], before, 'a refusal changes nothing');
      a.equal(refused.pricing.load().version, 1);
      a.ok((await refused.options.ledger.list()).some((e) => e.type === 'pricing.change_denied'));

      const stranger = build();
      const notOwner = await stranger.pricing.changePrice({
        service: 'email.send', price: '0.9999', effectiveFrom: '2027-01-01',
        authority: { kind: 'human', userId: 'someone-else' }
      });
      a.equal(notOwner.ok, false);
      a.equal(notOwner.code, 'NOT_OWNER');
      a.equal(stranger.pricing.load().prices['email.send'], before);

      const unknown = await stranger.pricing.changePrice({ service: 'nope.service', price: '1.00', effectiveFrom: '2027-01-01', authority: AUTHORITY });
      a.equal(unknown.ok, false);
      a.equal(unknown.code, 'UNKNOWN_SERVICE', 'a price is changed, not invented for a service that has none');
    }
  },
  {
    // Finding 8, high: with no approval channel the change went through anyway and the ledger
    // recorded approvalKind EXPLICIT - a record of an approval nobody gave.
    name: 'PRICING - no_approval_channel_means_no_price_change',
    fn: async () => {
      const { pricing, options } = build({ approval: null });
      const before = pricing.load();
      const res = await pricing.changePrice({ service: 'email.send', price: '0.9999', effectiveFrom: '2027-01-01', authority: AUTHORITY });
      a.equal(res.ok, false);
      a.equal(res.code, 'APPROVAL_UNAVAILABLE', 'the change is refused with a reason: ' + JSON.stringify(res));
      a.equal(pricing.load().prices['email.send'], before.prices['email.send'], 'the price did not move');
      a.equal(pricing.load().version, before.version, 'and no version was cut');
      a.equal((await options.ledger.list()).filter((e) => e.type === 'pricing.changed').length, 0, 'nothing claims a change');
      a.ok((await options.ledger.list()).some((e) => e.type === 'pricing.change_denied'), 'the refusal is recorded');
    }
  },
  {
    // Finding 28, medium: changePrice read the file, waited for the owner's answer, then saved the
    // stale copy and recorded afterwards. A change made while the answer was being given was lost,
    // and a ledger failure left a changed price with no record.
    name: 'PRICING - a_price_that_moved_during_the_approval_is_not_overwritten',
    fn: async () => {
      const dir = tempDir();
      const file = path.join(dir, 'pricing.json');
      let raced = false;
      const approval = {
        ask: async () => {
          // Another writer changes the file while the person is being asked.
          if (!raced) {
            raced = true;
            const other = JSON.parse(fs.readFileSync(file, 'utf8'));
            other.prices['email.send'] = '0.7777';
            other.version = other.version + 1;
            fs.writeFileSync(file, JSON.stringify(other, null, 2) + '\n');
          }
          return true;
        }
      };
      const pricing = createPricing({
        file,
        ledger: createLedger({ now: () => new Date('2026-12-14T10:00:00.000Z') }),
        approval,
        authority: AUTHORITY,
        userId: 'user-wael',
        lang: 'en',
        now: () => new Date('2026-12-14T10:00:00.000Z')
      });
      pricing.load();
      const res = await pricing.changePrice({ service: 'email.send', price: '0.9999', effectiveFrom: '2027-01-01', authority: AUTHORITY });
      a.equal(res.ok, false, 'the change is refused: ' + JSON.stringify(res));
      a.equal(res.code, 'PRICE_CHANGED_UNDERNEATH', 'and says why');
      a.equal(pricing.load().prices['email.send'], '0.7777', 'the other writer\'s price is intact');
      a.equal(pricing.load().version, 2, 'and its version stands');
    }
  },
  {
    // The other half of finding 28: the ledger record is the reason the price moved, so a change
    // that cannot be recorded is put back.
    name: 'PRICING - a_change_that_cannot_be_recorded_is_put_back',
    fn: async () => {
      const dir = tempDir();
      const file = path.join(dir, 'pricing.json');
      const realLedger = createLedger({ now: () => new Date('2026-12-14T10:00:00.000Z') });
      const ledger = Object.assign({}, realLedger, {
        append: (event) => {
          if (event && event.type === 'pricing.changed') throw new Error('ENOSPC: no space left on device');
          return realLedger.append(event);
        }
      });
      const pricing = createPricing({
        file, ledger, approval: createScriptedApproval({ answers: ['y'] }),
        authority: AUTHORITY, userId: 'user-wael', lang: 'en',
        now: () => new Date('2026-12-14T10:00:00.000Z')
      });
      const before = pricing.load();
      const res = await pricing.changePrice({ service: 'email.send', price: '0.9999', effectiveFrom: '2027-01-01', authority: AUTHORITY });
      a.equal(res.ok, false, 'the change is refused: ' + JSON.stringify(res));
      a.equal(res.code, 'LEDGER_UNAVAILABLE');
      a.equal(pricing.load().prices['email.send'], before.prices['email.send'], 'the price did not move');
      a.equal(pricing.load().version, before.version, 'and no version was cut');
    }
  },
  {
    name: 'PRICING - an existing quote keeps the price it was quoted at',
    fn: async () => {
      const { pricing, options } = build();
      const quote = pricing.quote('email.send', '2026-12-20');
      a.equal(quote.price, pricing.load().prices['email.send']);
      a.equal(quote.version, 1);
      await pricing.changePrice({ service: 'email.send', price: '0.5000', effectiveFrom: '2027-01-01', authority: AUTHORITY });
      const later = pricing.quote('email.send', '2027-01-05');
      a.equal(later.price, '0.5000', 'a quote after the effective date uses the new price');
      a.equal(later.version, 2);
      a.equal(quote.price, pricing.load().history[0].from, 'the old quote still says what it said');
      const quoted = (await options.ledger.list()).filter((e) => e.type === 'pricing.quoted');
      a.equal(quoted.length, 2);
      a.equal(quoted[0].data.price, quote.price, 'the ledger keeps the price recorded at request time');
      a.notEqual(quoted[0].data.price, quoted[1].data.price);
    }
  },
  {
    name: 'PRICING - the Pi minimum amount is a config value with a TODO, not an invented number',
    fn: async () => {
      const { pricing } = build();
      const loaded = pricing.load();
      a.equal(loaded.piMinAmount, null, 'no minimum is assumed');
      a.ok(/TODO/.test(String(loaded.piMinAmountNote)), 'the file says the value is still open');
    }
  }
];
