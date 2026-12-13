'use strict';
// The transport the model client uses by default: Node's own http and https.
//
// No SDK, no fetch polyfill, no dependency: a POST of JSON and a small response object with the
// three fields the client reads (ok, status, json/text). The browser build swaps this file for
// web/model.none.js, because a page cannot open a raw socket and should not pretend it can.
const http = require('http');
const https = require('https');

function createHttpTransport() {
  return function transport(url, init) {
    const request = init || {};
    return new Promise((resolve, reject) => {
      let parsed;
      try {
        parsed = new URL(String(url));
      } catch (err) {
        reject(new Error('MODEL_URL_INVALID'));
        return;
      }
      const lib = parsed.protocol === 'http:' ? http : https;
      const body = request.body === undefined || request.body === null ? '' : String(request.body);
      const headers = Object.assign({}, request.headers || {});
      if (body) headers['content-length'] = String(Buffer.byteLength(body));
      const req = lib.request({
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || undefined,
        path: parsed.pathname + (parsed.search || ''),
        method: request.method || 'POST',
        headers
      }, (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          resolve({
            ok: res.statusCode >= 200 && res.statusCode < 300,
            status: res.statusCode,
            async text() { return text; },
            async json() { return JSON.parse(text); }
          });
        });
      });
      req.on('error', (err) => reject(new Error('MODEL_SOCKET: ' + String(err && err.message ? err.message : err))));
      if (request.signal) {
        request.signal.addEventListener('abort', () => req.destroy(new Error('aborted')));
      }
      if (body) req.write(body);
      req.end();
    });
  };
}

module.exports = { createHttpTransport };
