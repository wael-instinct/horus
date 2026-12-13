'use strict';
// OpenTimestamps: committing a hash to a public chain, not just dating it.
//
// A calendar server takes a 32-byte digest, keeps it, and folds it into a Bitcoin transaction. The
// proof it hands back is *pending* until that transaction is confirmed, and completing and checking
// it needs an OpenTimestamps client (`ots upgrade`, `ots verify`) because the rest of the proof lives
// in the Bitcoin block header. This file does the part that can be done honestly without shipping a
// whole OTS implementation: it submits the digest to independent calendars, keeps their answers
// byte for byte, and records the time each one accepted it.
//
// What that proves today: these calendars received this digest at this time, and they publish their
// aggregation publicly. What it does not prove yet: that the digest is inside a confirmed Bitcoin
// block. That is what `ots upgrade` adds, and the anchor file says `pending: true` so nobody has to
// guess which of the two they are holding.
const DEFAULT_CALENDARS = [
  'https://alice.btc.calendar.opentimestamps.org/digest',
  'https://bob.btc.calendar.opentimestamps.org/digest'
];

function createOts(opts) {
  const options = opts || {};
  const env = options.env || {};
  const calendars = (options.calendars || (env.HORUS_OTS_CALENDARS ? String(env.HORUS_OTS_CALENDARS).split(',') : DEFAULT_CALENDARS))
    .map((url) => String(url).trim())
    .filter(Boolean);
  const transport = options.transport || ((url, init) => globalThis.fetch(url, init));
  const timeoutMs = options.timeoutMs || 20000;

  function toBase64(bytes) {
    let out = '';
    for (let i = 0; i < bytes.length; i += 3) {
      const b0 = bytes[i];
      const has1 = i + 1 < bytes.length;
      const has2 = i + 2 < bytes.length;
      const b1 = has1 ? bytes[i + 1] : 0;
      const b2 = has2 ? bytes[i + 2] : 0;
      out += 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'[b0 >> 2];
      out += 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'[((b0 & 3) << 4) | (b1 >> 4)];
      out += has1 ? 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'[((b1 & 15) << 2) | (b2 >> 6)] : '=';
      out += has2 ? 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'[b2 & 63] : '=';
    }
    return out;
  }

  async function submitTo(calendar, digestHex) {
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
    try {
      const response = await transport(calendar, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/octet-stream' },
        body: hexToBytes(digestHex),
        signal: controller ? controller.signal : undefined
      });
      if (!response || !response.ok) throw new Error('OTS_HTTP_FAILED: ' + (response ? response.status : 'no response'));
      const bytes = new Uint8Array(await response.arrayBuffer());
      if (bytes.length === 0) throw new Error('OTS_EMPTY_PROOF');
      return {
        calendar,
        proofBase64: toBase64(bytes),
        bytes: bytes.length,
        receivedAt: new Date().toISOString(),
        serverDate: response.headers && response.headers.get ? response.headers.get('date') : null,
        pending: true
      };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  async function stamp(digestHex) {
    if (!/^[0-9a-f]{64}$/i.test(String(digestHex || ''))) throw new Error('OTS_BAD_DIGEST: a stamp needs a sha256 digest in hex');
    const results = [];
    for (const calendar of calendars) {
      try {
        results.push(await submitTo(calendar, digestHex));
      } catch (err) {
        results.push({ calendar, error: String(err && err.message ? err.message : err) });
      }
    }
    const accepted = results.filter((row) => !row.error);
    if (accepted.length === 0) throw new Error('OTS_ALL_CALENDARS_FAILED: ' + results.map((row) => row.error).join('; '));
    return {
      digest: String(digestHex).toLowerCase(),
      proofs: results,
      accepted: accepted.length,
      note: 'pending: a calendar has the digest, and the proof only becomes complete once its Bitcoin transaction confirms. Complete and check it with an OpenTimestamps client (ots upgrade, ots verify).'
    };
  }

  return { stamp, calendars, describe: () => ({ calendars }) };
}

function hexToBytes(hex) {
  const text = String(hex || '').replace(/[^0-9a-fA-F]/g, '');
  const out = new Uint8Array(Math.floor(text.length / 2));
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return out;
}

module.exports = { createOts, DEFAULT_CALENDARS };
