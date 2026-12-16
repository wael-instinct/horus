'use strict';
// The human's signing key: the thing that makes an approval a signature instead of a claim.
//
// What this file owns:
//   - enrolling the key for a workspace (one key pair, ed25519, PEM on disk)
//   - encrypting it at rest with the human's passphrase (scrypt, AES-256-GCM, node:crypto)
//   - unlocking it with a passphrase and signing an approval statement
//
// What it does not own: whether the signature is good enough. The kernel verifies against the
// enrolled public key (src/kernel.js), so nothing here can decide its own approval.
//
// The passphrase is never stored, never logged and never written to the ledger. It exists for the
// length of one unlock.
//
// Scope note, because the difference matters: this closes forgery by claim. A tool result, a model
// plan or a queue entry that builds {kind:'human', userId} cannot produce a signature, so it cannot
// get an approval. It does not close code execution inside the agent process: code that runs there
// can call the kernel's own approval path with a statement it signed itself, or patch the check. The
// process seam is what closes that, and it is not built.
const nodeCrypto = require('crypto');   // scrypt and AES-GCM only; node:crypto is the one built-in here
const storage = require('./storage');
const port = require('../src/crypto-port');
const { canonical } = require('../src/canonical');
const { STATEMENT_FIELDS, buildStatement, buildApprovalStatement, buildOperationStatement } = require('../src/statement');

const KEY_FILE = 'human-key.pem';
const PUBLIC_FILE = 'human-public.pem';
const LABEL = 'ENCRYPTED HUMAN KEY';
// scrypt at these settings is roughly 16 MB and a fraction of a second on the machines this targets:
// enough to make a passphrase guess expensive, small enough to unlock on a phone.
const KDF = { name: 'scrypt', N: 16384, r: 8, p: 1, keyLen: 32 };

function keyPaths(dir) {
  if (!dir) throw new Error('human key: a state directory is required');
  return { dir, privatePath: storage.resolve(dir, KEY_FILE), publicPath: storage.resolve(dir, PUBLIC_FILE) };
}

function pemEncode(label, text) {
  const body = String(text).replace(/(.{64})/g, '$1\n').replace(/\n$/, '');
  return '-----BEGIN ' + label + '-----\n' + body + '\n-----END ' + label + '-----\n';
}

function pemDecode(label, text) {
  const begin = '-----BEGIN ' + label + '-----';
  const end = '-----END ' + label + '-----';
  const start = String(text).indexOf(begin);
  const stop = String(text).indexOf(end);
  if (start < 0 || stop < 0 || stop < start) throw new Error('HUMAN_KEY_UNREADABLE: the file is not a ' + label + ' block');
  return String(text).slice(start + begin.length, stop).replace(/\s+/g, '');
}

function deriveKey(passphrase, salt, params) {
  return nodeCrypto.scryptSync(String(passphrase), salt, params.keyLen, {
    N: params.N, r: params.r, p: params.p, maxmem: 64 * 1024 * 1024
  });
}

// The private half, encrypted with a key derived from the passphrase. A wrong passphrase cannot
// produce a key that authenticates the GCM tag, so a wrong passphrase is a refusal, not a crash.
function sealPrivatePem(privatePem, passphrase) {
  if (!passphrase || String(passphrase).length < 1) throw new Error('HUMAN_KEY_NO_PASSPHRASE: a passphrase is required');
  const salt = nodeCrypto.randomBytes(16);
  const iv = nodeCrypto.randomBytes(12);
  const key = deriveKey(passphrase, salt, KDF);
  const cipher = nodeCrypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(String(privatePem), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  const payload = {
    v: 1,
    kdf: { name: KDF.name, N: KDF.N, r: KDF.r, p: KDF.p, keyLen: KDF.keyLen, salt: salt.toString('base64') },
    cipher: { name: 'aes-256-gcm', iv: iv.toString('base64'), tag: tag.toString('base64') },
    ciphertext: ciphertext.toString('base64')
  };
  return pemEncode(LABEL, Buffer.from(JSON.stringify(payload), 'utf8').toString('base64'));
}

function openPrivatePem(fileText, passphrase) {
  let payload;
  try {
    payload = JSON.parse(Buffer.from(pemDecode(LABEL, fileText), 'base64').toString('utf8'));
  } catch (err) {
    throw new Error('HUMAN_KEY_UNREADABLE: ' + String(err && err.message ? err.message : err));
  }
  if (!payload || payload.v !== 1 || !payload.kdf || !payload.cipher) {
    throw new Error('HUMAN_KEY_UNREADABLE: the encrypted block is missing its parameters');
  }
  const salt = Buffer.from(payload.kdf.salt, 'base64');
  const iv = Buffer.from(payload.cipher.iv, 'base64');
  const tag = Buffer.from(payload.cipher.tag, 'base64');
  const key = deriveKey(passphrase, salt, {
    N: payload.kdf.N, r: payload.kdf.r, p: payload.kdf.p, keyLen: payload.kdf.keyLen
  });
  const decipher = nodeCrypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  let plain;
  try {
    plain = Buffer.concat([decipher.update(Buffer.from(payload.ciphertext, 'base64')), decipher.final()]).toString('utf8');
  } catch (err) {
    // One message for a wrong passphrase and for a tampered file: telling them apart tells an
    // attacker which of the two they got right.
    throw new Error('HUMAN_KEY_WRONG_PASSPHRASE: the passphrase does not open this key, or the file was changed');
  }
  return plain;
}

// Enrol: one key pair for this workspace. Refuses to overwrite an existing key unless asked, because
// replacing the human key silently would invalidate every approval anyone thought was signed.
function enrolHumanKey(opts) {
  const options = opts || {};
  const paths = keyPaths(options.dir);
  if (!options.passphrase) throw new Error('HUMAN_KEY_NO_PASSPHRASE: a passphrase is required to enrol a human key');
  const exists = storage.exists(paths.privatePath) || storage.exists(paths.publicPath);
  if (exists && options.force !== true) {
    throw new Error('HUMAN_KEY_EXISTS: ' + paths.privatePath + ' already exists; pass force to replace it');
  }
  const pair = port.generateKeyPair();
  const privatePem = port.exportPrivatePem(pair.privateKey);
  const publicPem = port.publicKeyPem(pair.publicKey);
  storage.mkdirp(paths.dir);
  // The public half first: a crash between the two writes leaves a public key with no private one,
  // which enrolment can fix, rather than a private key nobody can verify.
  storage.writeTextPrivate(paths.publicPath, publicPem);
  storage.writeTextPrivate(paths.privatePath, sealPrivatePem(privatePem, options.passphrase));
  return {
    dir: paths.dir,
    privatePath: paths.privatePath,
    publicPath: paths.publicPath,
    publicKeyPem: publicPem,
    fingerprint: fingerprintOf(publicPem)
  };
}

function fingerprintOf(publicPem) {
  return port.sha256(String(publicPem)).slice(0, 32);
}

function hasHumanKey(dir) {
  const paths = keyPaths(dir);
  return storage.exists(paths.privatePath) && storage.exists(paths.publicPath);
}

function readHumanPublicPem(dir) {
  const paths = keyPaths(dir);
  if (!storage.exists(paths.publicPath)) throw new Error('HUMAN_KEY_NOT_ENROLLED: no human key in ' + paths.dir);
  return storage.readText(paths.publicPath);
}

// Unlock: the passphrase opens the private half for the length of this call. Nothing is cached.
function loadHumanKey(opts) {
  const options = opts || {};
  const paths = keyPaths(options.dir);
  if (!storage.exists(paths.privatePath)) throw new Error('HUMAN_KEY_NOT_ENROLLED: no human key in ' + paths.dir);
  const fileText = storage.readText(paths.privatePath);
  const privatePem = openPrivatePem(fileText, options.passphrase);
  const privateKey = port.importPrivatePem(privatePem);
  return { privateKey, publicKeyPem: readHumanPublicPem(paths.dir), fingerprint: fingerprintOf(readHumanPublicPem(paths.dir)) };
}

// ed25519 over the canonical body, through the crypto port so the runtime stays swappable.
function signStatement(statement, privateKey) {
  return port.sign(canonical(statement), privateKey);
}

// One call for the ordinary path: build the body, sign it, hand back what the kernel takes.
function signApproval(opts) {
  const options = opts || {};
  const statement = options.statement
    ? buildStatement(options.statement)
    : buildOperationStatement(Object.assign({ operation: 'approve' }, options));
  const key = options.privateKey
    ? { privateKey: options.privateKey }
    : loadHumanKey({ dir: options.dir, passphrase: options.passphrase });
  return { statement, signature: signStatement(statement, key.privateKey) };
}

module.exports = {
  KEY_FILE,
  PUBLIC_FILE,
  STATEMENT_FIELDS,
  keyPaths,
  enrolHumanKey,
  hasHumanKey,
  readHumanPublicPem,
  loadHumanKey,
  buildStatement,
  buildApprovalStatement,
  signStatement,
  signApproval,
  fingerprintOf,
  sealPrivatePem,
  openPrivatePem
};
