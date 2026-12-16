'use strict';
// An authority in this process, for the two places that legitimately have one: the browser demo,
// which cannot spawn a daemon, and the tests that check the kernel itself.
//
// The node build does not use this. `createHorus` refuses to build an authority, and the agent
// talks to the authority process; this file exists so the demo and the kernel's own tests do not
// have to grow a second copy of the wiring.
const { createLedger } = require('./ledger');
const { createPolicyEngine } = require('./policy');
const { createRiskEngine } = require('./risk');
const { createAuthorityKernel } = require('./kernel');
const { createAocs } = require('./aocs');
const { createAuthorityFacade } = require('./authority-facade');

function createLocalAuthority(opts) {
  const options = opts || {};
  if (!options.registry) throw new Error('createLocalAuthority: registry required');
  const now = options.now || (() => new Date());
  const ledger = options.ledger || createLedger({ now, journal: options.journal || null });
  const policy = options.policy || createPolicyEngine({ registry: options.registry, constitution: options.constitution });
  const risk = options.risk || createRiskEngine({ registry: options.registry, overrides: options.riskOverrides });
  const kernel = createAuthorityKernel({
    ledger,
    registry: options.registry,
    policy,
    risk,
    userId: options.userId || 'user-wael',
    now,
    ttlMs: options.capsuleTtlMs,
    keys: options.keys,
    grantsStore: options.grantsStore || null,
    approvalsStore: options.approvalsStore || null,
    stateTransaction: options.stateTransaction || null,
    nonceStore: options.nonceStore || null,
    humanPublicKeyPem: options.humanPublicKeyPem || null,
    humanKeyFingerprint: options.humanKeyFingerprint || null,
    rotateJournal: options.rotateJournal || null
  });
  return createAuthorityFacade({ kernel, aocs: createAocs({ ledger, kernel, now }), ledger });
}

module.exports = { createLocalAuthority };
