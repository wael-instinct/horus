'use strict';
// The crypto seam. Everything in src/ that needs a hash, a random id or a signature goes through
// this file, and this file binds a runtime. Nothing else in src/ imports node:crypto, and nothing
// else touches a Node byte buffer.
//
// Why it exists: the same core should run in Node today and in a browser later without a rewrite.
// A browser build replaces this one require with an implementation of the same seven functions,
// written against WebCrypto. docs/runtime-port.md is the contract, including the one honest
// problem with it: WebCrypto is promise-based and this contract is synchronous, so a browser port
// either ships a synchronous SHA-256 (the demo page already has one) or the signing path becomes
// async. Nothing above the kernel would have to change for that.
const implementation = require('./adapters/crypto.node');

module.exports = implementation;
