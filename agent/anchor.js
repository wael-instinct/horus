'use strict';
// The anchor: a record of the ledger head that carries a date this device cannot set.
//
// The problem it solves is the one the evaluation named: a chain in localStorage or in a file proves
// that the history is internally consistent, not that it was not rewritten. If the same device holds
// the chain and the key, whoever can edit the file can also recompute every hash. An anchor is a
// copy of the head, dated by somebody else, that the owner keeps somewhere else. If the local chain
// is later rewritten, comparing it with the anchor shows it immediately.
//
// What dates it: the tip of the Bitcoin chain, read from a public API, with that block's own
// timestamp and height. That is a public, append-only, third-party record: nobody can produce a
// block hash before the block exists, so an anchor naming a block could not have been made before
// that block was mined. It is not a cryptographic timestamp from a timestamp authority (that needs a
// TSA and an ASN.1 response); the README says so in exactly those words.
//
// The record is signed with the kernel key, so a later edit to the anchor file is visible too, and
// the signature is checked by `./horus anchor --verify`.
const SOURCES = {
  blockstream: {
    tip: 'https://blockstream.info/api/blocks/tip/hash',
    block: 'https://blockstream.info/api/block/'
  },
  mempool: {
    tip: 'https://mempool.space/api/blocks/tip/hash',
    block: 'https://mempool.space/api/block/'
  }
};

function createAnchor(opts) {
  const options = opts || {};
  const env = options.env || {};
  const sourceName = options.source || env.HORUS_ANCHOR_SOURCE || 'blockstream';
  const source = SOURCES[sourceName] || SOURCES.blockstream;
  const transport = options.transport || ((url, init) => globalThis.fetch(url, init));
  const timeoutMs = options.timeoutMs || 15000;

  async function get(url) {
    const controller = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
    try {
      const response = await transport(url, {
        method: 'GET',
        headers: { accept: 'text/plain, application/json' },
        signal: controller ? controller.signal : undefined
      });
      if (!response || !response.ok) throw new Error('ANCHOR_HTTP_FAILED: ' + (response ? response.status : 'no response'));
      return { text: (await response.text()).trim(), date: response.headers && response.headers.get ? response.headers.get('date') : null };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  // The third-party part: a block hash, its height, and the time that block was mined.
  async function tip() {
    const hashReply = await get(source.tip);
    const hash = String(hashReply.text).split('\n')[0].trim();
    if (!/^[0-9a-f]{64}$/i.test(hash)) throw new Error('ANCHOR_BAD_TIP: the source did not return a block hash');
    const blockReply = await get(source.block + hash);
    let block;
    try {
      block = JSON.parse(blockReply.text);
    } catch (err) {
      throw new Error('ANCHOR_BAD_BLOCK: the source did not return a block as JSON');
    }
    const time = Number(block.timestamp);
    if (!block.id || !Number.isFinite(time)) throw new Error('ANCHOR_BAD_BLOCK: the block has no id or no timestamp');
    return {
      source: sourceName,
      hash: String(block.id),
      height: Number(block.height),
      time: new Date(time * 1000).toISOString(),
      // The server's own clock, a second third-party opinion, kept because it is cheap.
      serverDate: hashReply.date ? new Date(hashReply.date).toISOString() : null
    };
  }

  async function record(input) {
    const req = input || {};
    if (!req.head) throw new Error('ANCHOR_NO_HEAD: an anchor needs the head of a chain');
    const block = await tip();
    return {
      version: 1,
      what: 'horus-ledger-head',
      head: String(req.head),
      length: Number(req.length || 0),
      block,
      note: 'the block time is the third-party date; the local time is not used for it'
    };
  }

  return { record, tip, describe: () => ({ source: sourceName }) };
}

// Check an anchor against a chain and against the public block it names. Two separate answers:
// the chain check is offline and needs only the anchor and the events; the block check is online.
function checkAnchor(anchor, events, opts) {
  const options = opts || {};
  const problems = [];
  if (!anchor || typeof anchor !== 'object') return { ok: false, problems: ['the anchor is not an object'] };
  if (!anchor.head) problems.push('the anchor has no head');
  if (!anchor.block || !anchor.block.hash) problems.push('the anchor names no block');

  // The anchored head must be the head of the first `length` events, or an earlier head of the same
  // chain. Anything else means the chain this anchor describes is not the chain in front of us.
  const rows = Array.isArray(events) ? events : [];
  const atLength = Number(anchor.length || 0);
  let found = false;
  if (atLength > 0 && rows.length >= atLength) {
    found = rows[atLength - 1] && rows[atLength - 1].hash === anchor.head;
  }
  if (!found) problems.push('the anchored head is not at position ' + atLength + ' of this chain');

  if (options.blockCheck && typeof options.blockCheck === 'function') {
    const verdict = options.blockCheck(anchor.block);
    if (verdict && verdict.ok === false) problems.push('the block does not match the public record: ' + (verdict.detail || ''));
  }
  return { ok: problems.length === 0, problems };
}

module.exports = { createAnchor, checkAnchor, SOURCES };
