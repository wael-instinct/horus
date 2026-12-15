'use strict';
// The kernel's signing key, kept in the workspace instead of being made fresh on every start.
//
// Why it matters: an export signed by a key that was generated this morning proves only that this
// morning's process signed it. If the key is the same one tomorrow, and its public half was
// published before the fact, then a signature can be checked against a key that existed when the
// claim was made, and a rewritten log re-signed with a brand new key fails that check.
//
// Files, next to the rest of the state:
//   state/kernel-key.pem      the private key. Readable by this user only, where the platform allows.
//   state/kernel-public.pem   the public key. This is the file a person publishes, and the file
//                             ./horus verify-export --key <path> checks a signature against.
//
// A key file that does not parse is an error, never a fresh key: silently replacing a key would
// break every signature made with the old one while looking like nothing happened.
const storage = require('./storage');
const port = require('../src/crypto-port');

function fingerprint(publicKeyPem) {
  return port.sha256(String(publicKeyPem)).slice(0, 32);
}

function loadOrCreateKernelKeys(opts) {
  const options = opts || {};
  const dir = options.dir;
  if (!dir) throw new Error('loadOrCreateKernelKeys: a directory is required');
  const privatePath = storage.resolve(dir, 'kernel-key.pem');
  const publicPath = storage.resolve(dir, 'kernel-public.pem');
  storage.mkdirp(dir);

  let havePrivate = storage.exists(privatePath);
  let havePublic = storage.exists(publicPath);
  if (havePrivate !== havePublic) {
    // Another process may be in the middle of creating the pair: it writes the private half first.
    // Wait for it rather than failing a start that is about to be fine.
    for (let i = 0; i < 100 && havePrivate !== havePublic; i++) {
      if (typeof storage.sleepSync === 'function') storage.sleepSync(5);
      havePrivate = storage.exists(privatePath);
      havePublic = storage.exists(publicPath);
    }
  }
  if (havePrivate !== havePublic) {
    throw new Error('KEY_HALF_MISSING: ' + (havePrivate ? privatePath : publicPath) + ' exists without its pair; refusing to invent one');
  }

  if (havePrivate) {
    const privatePem = storage.readText(privatePath);
    const publicPem = storage.readText(publicPath);
    let privateKey;
    try {
      privateKey = port.importPrivatePem(privatePem);
    } catch (err) {
      throw new Error('KEY_UNREADABLE: ' + privatePath + ' is not a key this runtime can load');
    }
    // The public file is what the gateway verifies capsules against, and it is a separate file, so
    // swapping it would make the gateway trust capsules signed by someone else. A probe signature
    // proves the two files are one pair, whatever the runtime's key API can derive.
    const publicKey = port.publicKeyFromPem(publicPem);
    const probe = 'horus-key-pair-probe';
    let paired = false;
    try {
      paired = port.verify(probe, publicKey, port.sign(probe, privateKey)) === true;
    } catch (err) {
      paired = false;
    }
    if (!paired) {
      throw new Error('KEY_PAIR_MISMATCH: ' + publicPath + ' is not the public half of ' + privatePath +
        '; the gateway would trust capsules this workspace did not sign');
    }
    return {
      privateKey,
      publicKey,
      publicKeyPem: publicPem,
      path: privatePath,
      publicPath,
      created: false,
      fingerprint: fingerprint(publicPem)
    };
  }

  const generated = port.generateKeyPair();
  const publicPem = port.publicKeyPem(generated.publicKey);
  // First start is a race: two processes starting together must not each write their own key over
  // the other's. The private half is created exclusively, so exactly one of them wins it, and the
  // loser reads the winner's pair instead of overwriting it.
  // The race is a property of two processes, and a page is one context: the browser port says so
  // itself (exclusiveLockSupport: 'single-context'), so it keeps the plain write.
  const exclusiveCreate = typeof storage.writeTextExclusive === 'function' && storage.name === 'node';
  let won = false;
  try {
    if (exclusiveCreate) {
      storage.writeTextExclusive(privatePath, port.exportPrivatePem(generated.privateKey), 0o600);
      won = true;
    } else {
      storage.writeTextPrivate(privatePath, port.exportPrivatePem(generated.privateKey));
      won = true;
    }
  } catch (err) {
    if (!err || err.code !== 'EEXIST') throw err;
  }
  if (!won) {
    // The winner wrote its private half directly at the path, so a reader can catch it mid-write.
    // Retry the read rather than failing a start that is about to be fine.
    let lastErr = null;
    for (let i = 0; i < 200; i++) {
      try {
        if (storage.exists(privatePath) && storage.exists(publicPath)) return loadOrCreateKernelKeys(options);
      } catch (err) {
        lastErr = err;
      }
      if (typeof storage.sleepSync === 'function') storage.sleepSync(5);
    }
    throw lastErr || new Error('KEY_PAIR_RACE: ' + privatePath + ' was created by another process but its public half never appeared');
  }
  try {
    storage.writeText(publicPath, publicPem);
  } catch (err) {
    // A private half with no public half is a workspace that cannot start, so it is not left behind.
    try { storage.remove(privatePath); } catch (cleanupErr) { /* nothing more to do */ }
    throw err;
  }
  return {
    privateKey: generated.privateKey,
    publicKey: generated.publicKey,
    publicKeyPem: publicPem,
    path: privatePath,
    publicPath,
    created: true,
    fingerprint: fingerprint(publicPem)
  };
}

module.exports = { loadOrCreateKernelKeys, fingerprint };
