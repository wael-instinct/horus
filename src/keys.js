'use strict';
// The only module that creates the Authority Kernel signing key.
// Dependency rule (section 10): only authority-kernel may reach a signing key.
// tests/structure.test.js asserts that no other module imports this file.
// The key pair comes from the crypto port, so this module is runtime-agnostic too.
const port = require('./crypto-port');

function generateKernelKeys() {
  const { publicKey, privateKey } = port.generateKeyPair();
  return {
    publicKey,
    privateKey,
    publicKeyPem: port.publicKeyPem(publicKey)
  };
}

module.exports = { generateKernelKeys };
