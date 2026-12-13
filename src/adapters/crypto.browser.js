'use strict';
// Browser implementation of the crypto port. Same seven functions, same synchronous contract, so
// the whole core runs in a page without a rewrite.
//
// Two differences from the Node adapter. Both are deliberate, both are shown in the page itself,
// and neither is hidden in a comment only a developer would read:
//
//   1. SHA-256 is plain JavaScript here. WebCrypto's digest is promise-based and the port is
//      synchronous, so a promise would force the signing path to become async and change every
//      caller. A synchronous hash keeps the contract. tests/browser.test.js compares this one with
//      Node's byte for byte, Arabic text included.
//
//   2. The capsule signature is HMAC-SHA256 under a per-page kernel key, not Ed25519. WebCrypto can
//      do Ed25519, but only asynchronously, and this contract is synchronous. What the signature
//      proves: the capsule was minted by the kernel object in this page, and a capsule with any
//      field changed is refused. What it does not prove: that it came from somewhere else, because
//      the verifying key is the same secret as the signing key. In Node the kernel holds an Ed25519
//      private key and the gateway only holds the public one, which is the stronger arrangement.
//      Closing that gap needs the async signing path written down in docs/runtime-port.md.
//
// Nothing else changes: the same canonical JSON, the same capsule fields, the same six gateway
// checks, the same hash-chained ledger.

const K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

function utf8Bytes(text) {
  return new TextEncoder().encode(String(text));
}

function sha256Bytes(bytes) {
  const H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const length = bytes.length;
  const total = ((length + 9 + 63) >> 6) << 6;
  const buffer = new Uint8Array(total);
  buffer.set(bytes);
  buffer[length] = 0x80;
  const view = new DataView(buffer.buffer);
  const bits = length * 8;
  view.setUint32(total - 8, Math.floor(bits / 4294967296), false);
  view.setUint32(total - 4, bits >>> 0, false);
  const w = new Uint32Array(64);
  for (let offset = 0; offset < total; offset += 64) {
    let i;
    for (i = 0; i < 16; i += 1) w[i] = view.getUint32(offset + i * 4, false);
    for (i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (i = 0; i < 64; i += 1) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i += 1) {
    out[i * 4] = (H[i] >>> 24) & 255;
    out[i * 4 + 1] = (H[i] >>> 16) & 255;
    out[i * 4 + 2] = (H[i] >>> 8) & 255;
    out[i * 4 + 3] = H[i] & 255;
  }
  return out;
}

function hmacBytes(keyBytes, messageBytes) {
  const block = 64;
  let key = keyBytes;
  if (key.length > block) key = sha256Bytes(key);
  const padded = new Uint8Array(block);
  padded.set(key);
  const inner = new Uint8Array(block + messageBytes.length);
  const outer = new Uint8Array(block + 32);
  for (let i = 0; i < block; i += 1) {
    inner[i] = padded[i] ^ 0x36;
    outer[i] = padded[i] ^ 0x5c;
  }
  inner.set(messageBytes, block);
  outer.set(sha256Bytes(inner), block);
  return sha256Bytes(outer);
}

function toHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
  return out;
}

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function toBase64(bytes) {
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

function hexToBytes(hex) {
  const text = String(hex || '').replace(/[^0-9a-fA-F]/g, '');
  const out = new Uint8Array(Math.floor(text.length / 2));
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function webCrypto() {
  const source = typeof globalThis !== 'undefined' ? globalThis : (typeof self !== 'undefined' ? self : {});
  if (source.crypto && typeof source.crypto.getRandomValues === 'function') return source.crypto;
  throw new Error('CRYPTO_UNAVAILABLE: this browser has no crypto.getRandomValues');
}

module.exports = {
  name: 'browser',
  runtime: 'browser',
  algorithm: 'hmac-sha256',
  sha256(text) {
    return toHex(sha256Bytes(utf8Bytes(text)));
  },
  randomHex(bytes) {
    const out = new Uint8Array(Math.max(1, Number(bytes) || 1));
    webCrypto().getRandomValues(out);
    return toHex(out);
  },
  generateKeyPair() {
    // One secret, two handles: in a page the verifier and the signer are the same object anyway,
    // and pretending otherwise would be the fake version of this file.
    const key = this.randomHex(32);
    return {
      publicKey: { alg: 'hmac-sha256', key },
      privateKey: { alg: 'hmac-sha256', key }
    };
  },
  publicKeyPem(publicKey) {
    return 'hmac-sha256:' + (publicKey && publicKey.key ? publicKey.key : String(publicKey || ''));
  },
  publicKeyFromPem(pem) {
    return { alg: 'hmac-sha256', key: String(pem || '').replace(/^hmac-sha256:/, '') };
  },
  // In the page the "key" is a shared secret, so exporting it is exporting the MAC key. The page
  // says so; nothing here pretends otherwise.
  exportPrivatePem(privateKey) {
    return 'hmac-sha256:' + (privateKey && privateKey.key ? privateKey.key : '');
  },
  importPrivatePem(pem) {
    return { alg: 'hmac-sha256', key: String(pem || '').replace(/^hmac-sha256:/, '').trim() };
  },
  sign(text, privateKey) {
    const key = hexToBytes(privateKey && privateKey.key ? privateKey.key : '');
    return toBase64(hmacBytes(key, utf8Bytes(text)));
  },
  verify(text, publicKey, signatureBase64) {
    try {
      const key = hexToBytes(publicKey && publicKey.key ? publicKey.key : '');
      const expected = toBase64(hmacBytes(key, utf8Bytes(text)));
      const given = String(signatureBase64 || '');
      if (expected.length !== given.length) return false;
      let same = 0;
      for (let i = 0; i < expected.length; i += 1) same |= expected.charCodeAt(i) ^ given.charCodeAt(i);
      return same === 0;
    } catch (err) {
      return false;
    }
  }
};
