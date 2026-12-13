'use strict';
// Node implementation of the crypto port. This is the ONLY file under src/ that touches node:crypto,
// and a structural test pins that (tests/runtime.test.js).
//
// The contract is small on purpose, so a browser build can implement it with WebCrypto:
//   sha256(text) -> hex string
//   randomHex(bytes) -> hex string
//   generateKeyPair() -> { publicKey, privateKey }   (opaque handles)
//   publicKeyPem(publicKey) -> string
//   sign(canonicalText, privateKey) -> base64 string
//   verify(canonicalText, publicKey, signatureBase64) -> boolean
// docs/runtime-port.md says what the browser implementation has to answer, including the one
// honest problem with it (WebCrypto is promise-based and this contract is synchronous).
const nodeCrypto = require('crypto');

module.exports = {
  name: 'node',
  runtime: 'node',
  sha256(text) {
    return nodeCrypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
  },
  randomHex(bytes) {
    return nodeCrypto.randomBytes(bytes).toString('hex');
  },
  generateKeyPair() {
    const pair = nodeCrypto.generateKeyPairSync('ed25519');
    return { publicKey: pair.publicKey, privateKey: pair.privateKey };
  },
  publicKeyPem(publicKey) {
    return publicKey.export({ type: 'spki', format: 'pem' });
  },
  // The other direction, so a verifier can check a signature from a file it was handed and needs
  // nothing but the public key in that file.
  publicKeyFromPem(pem) {
    return nodeCrypto.createPublicKey(String(pem));
  },
  sign(text, privateKey) {
    return nodeCrypto.sign(null, Buffer.from(String(text), 'utf8'), privateKey).toString('base64');
  },
  verify(text, publicKey, signatureBase64) {
    try {
      return nodeCrypto.verify(
        null,
        Buffer.from(String(text), 'utf8'),
        publicKey,
        Buffer.from(String(signatureBase64), 'base64')
      );
    } catch (err) {
      return false;
    }
  }
};
