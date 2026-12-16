'use strict';
// One human key for the agent tests, and the signer that goes with it.
//
// The agent tests run a real agent: a plan, a gate, an approval. Since an approval now has to be a
// signature, those tests need a human who can sign, and this is that human. The private half never
// reaches the kernel: the agent gets the public half and a function that signs, which is exactly the
// shape the CLI wires to a passphrase prompt.
const port = require('../src/crypto-port');
const { canonical } = require('../src/canonical');
const { buildOperationStatement } = require('../src/statement');

// A fixed key, not a generated one. Every test process signs as this human, and since the seam the
// authority that verifies the signature is a *different* process: a key generated at require time
// would give each process its own human, and a grant signed in one would never verify in the other.
// This is a fixture. It is in the test tree, it is worthless outside it, and nothing in the product
// reads it.
const FIXTURE_PRIVATE_PEM = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIP/SEFGOjwvqXpA/hgpSAj6r2uP+BQJaBtVo2Z+hJ+Ze
-----END PRIVATE KEY-----
`;
const pair = { privateKey: port.importPrivatePem(FIXTURE_PRIVATE_PEM) };
pair.publicKey = port.publicKeyFromPem(`-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAfn7ZaA1TQGml5fQoC7Ai0x3pDCJUtpA0yFsEpfwG9lU=
-----END PUBLIC KEY-----
`);
const publicKeyPem = port.publicKeyPem(pair.publicKey);
const fingerprint = port.sha256(publicKeyPem).slice(0, 32);

const TEST_HUMAN = {
  privateKey: pair.privateKey,
  publicKeyPem,
  fingerprint,
  // The statement for one step, signed. Same fields, same canonical form, same key type as the CLI.
  statement(fields, overrides) {
    const o = overrides || {};
    const body = buildOperationStatement(Object.assign({ userId: 'user-wael', policyVersion: '1.0.0', now: new Date() }, fields, o.now ? { now: o.now } : {}));
    return Object.assign({}, body, { signature: port.sign(canonical(body), pair.privateKey) });
  }
};

// What createAgent needs: the public half, and something that signs when the gate asks.
function humanKeyOptions(human) {
  const h = human || TEST_HUMAN;
  return {
    humanKey: { publicKeyPem: h.publicKeyPem, fingerprint: h.fingerprint },
    signStatement: async (fields) => {
      const signed = h.statement(fields);
      const signature = signed.signature;
      const body = Object.assign({}, signed);
      delete body.signature;
      return { statement: body, signature };
    }
  };
}

// The authority's clock, when the kernel exposes one: a statement has to be issued inside its
// window against that clock, not against the test runner's.
function kernelNow(kernel) {
  try { return typeof kernel.now === 'function' ? kernel.now() : undefined; } catch (err) { return undefined; }
}

// Sign-then-call helpers for the tests that drive the kernel directly. They add the statement the
// kernel now requires and keep the call site readable; nothing here skips a check, the statement is
// the same one the CLI builds.
function signGrantStanding(kernel, input, human) {
  const fields = Object.assign({}, input);
  delete fields.authority;
  fields.statement = (human || (kernel && kernel.testHuman) || TEST_HUMAN).statement(Object.assign({ operation: 'grant-standing' }, fields), { now: kernelNow(kernel) });
  return kernel.grantStandingGrant(fields);
}

function signRevokeStanding(kernel, input, human) {
  const fields = Object.assign({}, input);
  delete fields.authority;
  fields.statement = (human || (kernel && kernel.testHuman) || TEST_HUMAN).statement(Object.assign({ operation: 'revoke-standing' }, fields), { now: kernelNow(kernel) });
  return kernel.revokeStandingGrant(fields);
}

function signRegisterPolicyGrant(kernel, input, human) {
  const fields = Object.assign({}, input);
  delete fields.authority;
  fields.statement = (human || (kernel && kernel.testHuman) || TEST_HUMAN).statement(Object.assign({ operation: 'register-policy-grant' }, fields), { now: kernelNow(kernel) });
  return kernel.registerPolicyGrant(fields);
}

function signRevokePolicyGrant(kernel, input, human) {
  const fields = Object.assign({}, input);
  delete fields.authority;
  fields.statement = (human || (kernel && kernel.testHuman) || TEST_HUMAN).statement(Object.assign({ operation: 'revoke-policy-grant' }, fields), { now: kernelNow(kernel) });
  return kernel.revokePolicyGrant(fields);
}

function signRevokeCapsule(kernel, capsuleId, input, human) {
  const fields = Object.assign({}, input || {});
  delete fields.authority;
  fields.statement = (human || (kernel && kernel.testHuman) || TEST_HUMAN).statement(Object.assign({ operation: 'revoke-capsule', capsuleId }, fields), { now: kernelNow(kernel) });
  return kernel.revoke(capsuleId, fields);
}

function signAuthorize(kernel, input, human) {
  const fields = Object.assign({}, input);
  delete fields.authority;
  fields.statement = (human || (kernel && kernel.testHuman) || TEST_HUMAN).statement(Object.assign({ operation: 'authorize' }, fields), { now: kernelNow(kernel) });
  return kernel.authorize(fields);
}

function signSetAgentState(kernel, agentId, state, input, human) {
  const fields = Object.assign({}, input || {});
  delete fields.authority;
  fields.statement = (human || (kernel && kernel.testHuman) || TEST_HUMAN).statement(Object.assign({ operation: 'set-agent-state', agentId, state }, fields), { now: kernelNow(kernel) });
  return kernel.setAgentState(agentId, state, fields);
}

module.exports = {
  TEST_HUMAN,
  humanKeyOptions,
  signGrantStanding,
  signRevokeStanding,
  signRegisterPolicyGrant,
  signRevokePolicyGrant,
  signRevokeCapsule,
  signAuthorize,
  signSetAgentState
};
