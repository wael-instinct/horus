'use strict';
// The execution ticket brand. Imported by registry.js (to check) and gateway.js (to mint).
// tests/structure.test.js asserts no other module imports it.
module.exports = { TICKET: Symbol('horus.gateway.ticket') };
