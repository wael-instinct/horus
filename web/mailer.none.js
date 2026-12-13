'use strict';
// The browser has no raw socket, so it has no SMTP client. The mail tool in a page writes the
// composed RFC 5322 message into the page's own store and offers it for download, and the result
// says sent:false. That is the honest version: a file is not a delivery, and the page never claims
// one happened.
//
// What would make it send for real, without pretending: a relay. agent/mailer.js already takes its
// socket work from one factory, so a browser build points that factory at a fetch() to an endpoint
// that accepts the same { from, to, raw } and does the SMTP itself. Until such a relay exists here,
// this file throws and the tool falls back to the file transport, which is where it starts anyway
// because no SMTP host is configured in a page.
function createSmtpClient() {
  throw new Error('SMTP_UNAVAILABLE_IN_BROWSER: a page cannot open a raw socket; point the mail seam at a relay to send for real');
}

module.exports = { createSmtpClient };
