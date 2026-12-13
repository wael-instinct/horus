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

  const havePrivate = storage.exists(privatePath);
  const havePublic = storage.exists(publicPath);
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
    return {
      privateKey,
      publicKey: port.publicKeyFromPem(publicPem),
      publicKeyPem: publicPem,
      path: privatePath,
      publicPath,
      created: false,
      fingerprint: fingerprint(publicPem)
    };
  }

  const generated = port.generateKeyPair();
  const publicPem = port.publicKeyPem(generated.publicKey);
  storage.writeTextPrivate(privatePath, port.exportPrivatePem(generated.privateKey));
  storage.writeText(publicPath, publicPem);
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
