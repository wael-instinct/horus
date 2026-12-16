'use strict';
// A page cannot start a process, so it cannot start the authority either. The browser build is a
// demo with an authority inside the page (src/local-authority.js), and the page says so in both
// languages. Reaching this function in a page is a wiring mistake, and it says so rather than
// pretending a daemon exists.
function ensureAuthority() {
  const err = new Error('AUTHORITY_UNAVAILABLE: a page cannot start the authority process. The browser build is a demo with an in-page authority.');
  err.code = 'AUTHORITY_UNAVAILABLE';
  throw err;
}

module.exports = { ensureAuthority };
