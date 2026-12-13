'use strict';
// The browser stand-in for agent/model.http.js. A page has no raw sockets, so there is no default
// transport here: the page runs the scripted planner, and a page that is handed a model client has
// to hand it a transport too. It refuses by name instead of failing somewhere confusing later.
function createHttpTransport() {
  return function transport() {
    return Promise.reject(new Error('MODEL_NO_TRANSPORT: a page cannot open a socket, so it needs a transport of its own'));
  };
}

module.exports = { createHttpTransport };
