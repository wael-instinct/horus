'use strict';
// Small text helpers shared by the search and mail layers.
//
// Runtime-agnostic on purpose: no Buffer, no btoa, no Node built-ins. TextEncoder exists in Node 18
// and in every browser, so the same code runs in both without a rewrite. A browser build needs
// nothing here changed.

const NAMED = {
  amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ',
  hellip: '…', mdash: '—', ndash: '–', rsquo: '’', lsquo: '‘',
  rdquo: '”', ldquo: '“', laquo: '«', raquo: '»', middot: '·'
};

// Decode the entities a search page puts in a title or a snippet, so what we store is the text a
// person would read, not the markup around it.
function decodeEntities(input) {
  return String(input === undefined || input === null ? '' : input).replace(/&(#x?[0-9a-fA-F]+|[a-zA-Z]+);/g, (whole, body) => {
    if (body[0] === '#') {
      const hex = body[1] === 'x' || body[1] === 'X';
      const code = hex ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
      if (!Number.isFinite(code) || code < 0 || code > 0x10ffff) return whole;
      try { return String.fromCodePoint(code); } catch (err) { return whole; }
    }
    const named = NAMED[body.toLowerCase()];
    return named === undefined ? whole : named;
  });
}

function stripTags(input) {
  return decodeEntities(String(input === undefined || input === null ? '' : input).replace(/<[^>]*>/g, ' '))
    .replace(/\s+/g, ' ')
    .trim();
}

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

// UTF-8 to base64, by hand, because Buffer is Node-only and btoa is Latin-1 only (it mangles
// Arabic). The browser build and the Node build therefore produce identical bytes.
function base64(input) {
  const bytes = new TextEncoder().encode(String(input === undefined || input === null ? '' : input));
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < bytes.length;
    const has2 = i + 2 < bytes.length;
    const b1 = has1 ? bytes[i + 1] : 0;
    const b2 = has2 ? bytes[i + 2] : 0;
    out += ALPHABET[b0 >> 2];
    out += ALPHABET[((b0 & 3) << 4) | (b1 >> 4)];
    out += has1 ? ALPHABET[((b1 & 15) << 2) | (b2 >> 6)] : '=';
    out += has2 ? ALPHABET[b2 & 63] : '=';
  }
  return out;
}

// Break a long line into fixed-width chunks, the shape base64 wants in a mail body.
function wrap(input, width) {
  const size = width > 0 ? width : 76;
  const text = String(input === undefined || input === null ? '' : input);
  if (text.length <= size) return text;
  const lines = [];
  for (let i = 0; i < text.length; i += size) lines.push(text.slice(i, i + size));
  return lines.join('\r\n');
}

function isAscii(input) {
  return /^[\x00-\x7F]*$/.test(String(input === undefined || input === null ? '' : input));
}

module.exports = { decodeEntities, stripTags, base64, wrap, isAscii };
