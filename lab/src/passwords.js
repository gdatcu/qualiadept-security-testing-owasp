'use strict';
// Password storage.
//  vulnerable: unsalted MD5 hex (A02 – fast, unsalted, rainbow-table friendly)
//  secure:     Argon2id, OWASP minimum profile m=19456 KiB, t=2, p=1 (pure JS, @noble/hashes)
const crypto = require('crypto');
const { SECURE } = require('./config');

const ARGON = { t: 2, m: 19456, p: 1, dkLen: 32 };
let argon2id = null;
if (SECURE) {
  // eslint-disable-next-line global-require
  ({ argon2id } = require('@noble/hashes/argon2'));
}

const md5 = (plain) => crypto.createHash('md5').update(String(plain), 'utf8').digest('hex');
const b64 = (buf) => Buffer.from(buf).toString('base64').replace(/=+$/, '');

function hash(plain) {
  if (!SECURE) return md5(plain);
  const salt = crypto.randomBytes(16);
  const digest = argon2id(Buffer.from(String(plain), 'utf8'), salt, ARGON);
  return `$argon2id$v=19$m=${ARGON.m},t=${ARGON.t},p=${ARGON.p}$${b64(salt)}$${b64(digest)}`;
}

function verify(plain, stored) {
  if (typeof stored !== 'string' || !stored) return false;
  if (stored.startsWith('$argon2id$')) {
    if (!argon2id) ({ argon2id } = require('@noble/hashes/argon2'));
    const parts = stored.split('$'); // ['', 'argon2id', 'v=19', 'm=..,t=..,p=..', salt, hash]
    if (parts.length !== 6) return false;
    const params = {};
    for (const kv of parts[3].split(',')) {
      const [k, v] = kv.split('=');
      params[k] = Number(v);
    }
    const salt = Buffer.from(parts[4], 'base64');
    const expected = Buffer.from(parts[5], 'base64');
    const actual = Buffer.from(argon2id(Buffer.from(String(plain), 'utf8'), salt, {
      t: params.t, m: params.m, p: params.p, dkLen: expected.length,
    }));
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  }
  return md5(plain) === stored;
}

function describe(stored) {
  if (typeof stored === 'string' && stored.startsWith('$argon2id$')) {
    return { algorithm: 'argon2id', salted: true, params: stored.split('$')[3] };
  }
  return { algorithm: 'md5', salted: false };
}

// Used on the secure login path for unknown e-mails, so both branches cost one hash verification.
const DUMMY_HASH = SECURE ? hash('finpulse-dummy-password-for-constant-time') : md5('dummy');

const BREACHED = new Set([
  'password123!', 'qwerty123456', 'password1234', '123456789012', 'parola123456',
  'admin#2026', 'alpha#2026', 'welcome12345', 'finpulse2026!', 'iloveyou1234',
]);
function checkPolicy(plain) {
  if (typeof plain !== 'string' || plain.length < 12) return false;
  if (BREACHED.has(plain.toLowerCase())) return false;
  return true;
}

module.exports = { hash, verify, describe, md5, DUMMY_HASH, checkPolicy, ARGON };
