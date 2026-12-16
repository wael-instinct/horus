'use strict';
// One human key for the agent tests, and the signer that goes with it.
//
// The agent tests run a real agent: a plan, a gate, an approval. Since an approval now has to be a
// signature, those tests need a human who can sign, and this is that human. The private half never
// reaches the kernel: the agent gets the public half and a function that signs, which is exactly the
// shape the CLI wires to a passphrase prompt.
const port = require('../src/crypto-port');
const { canonical } = require('../src/canonical');
const { buildApprovalStatement } = require('../agent/human-key');

const pair = port.generateKeyPair();
const publicKeyPem = port.publicKeyPem(pair.publicKey);
const fingerprint = port.sha256(publicKeyPem).slice(0, 32);

const TEST_HUMAN = {
  privateKey: pair.privateKey,
  publicKeyPem,
  fingerprint,
  // The statement for one step, signed. Same fields, same canonical form, same key type as the CLI.
  statement(fields) {
    const body = buildApprovalStatement(Object.assign({ userId: 'user-wael', policyVersion: '1.0.0', now: new Date() }, fields));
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

module.exports = { TEST_HUMAN, humanKeyOptions };
