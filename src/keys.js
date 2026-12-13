'use strict';
// The only module that creates the Authority Kernel signing key.
// Dependency rule (section 10): only authority-kernel may reach a signing key.
// tests/structure.test.js asserts that no other module imports this file.
const crypto = require('crypto');

function generateKernelKeys() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKey,
    privateKey,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' })
  };
}

module.exports = { generateKernelKeys };
