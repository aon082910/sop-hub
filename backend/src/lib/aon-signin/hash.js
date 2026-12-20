// Password hashing for the AoN Sign-In Spec (SPEC.md in the repo root).
// Port of go/signin/hash.go. Rule IDs such as S-PASS-1 point at the spec.

//
// argon2id (1.0.2): node:crypto's built-in argon2 on Node 24.7+, else @node-rs/argon2. Both give the same
// bytes (every cases.json vector passes with each). bcryptjs loads only when a bcrypt hash is verified.
// Both packages load lazily with import(), so an app on Node 24.7+ needs neither until it meets a bcrypt
// hash, and CommonJS apps can still require() this module (no top-level await).

import * as nodeCrypto from 'node:crypto';
import { promisify } from 'node:util';

const { randomBytes, scrypt, pbkdf2, timingSafeEqual } = nodeCrypto;
const scryptAsync = promisify(scrypt);
const pbkdf2Async = promisify(pbkdf2);
/** node:crypto argon2 (Node 24.7+), or null on older Node. */
// Cast: @types/node before 24.7 has no argon2, and TypeScript apps may type-check this file.
const cryptoArgon2 = /** @type {any} */ (nodeCrypto).argon2;
const builtinArgon2 = typeof cryptoArgon2 === 'function' ? promisify(cryptoArgon2) : null;

// Argon2id settings for new hashes (S-PASS-1): OWASP minimum, fits a Raspberry Pi.
export const ARGON_MEMORY = 19456; // KiB
export const ARGON_TIME = 2;
export const ARGON_THREADS = 1;
const ARGON_SALT_LEN = 16;
const ARGON_KEY_LEN = 32;
const ALGORITHM_ARGON2ID = 2; // @node-rs/argon2 Algorithm.Argon2id (const enum, not exported at runtime)
const VERSION_0X13 = 1; // @node-rs/argon2 Version.V0x13, the "v=19" in the PHC string

export const BACKEND_BUILTIN = 'node:crypto';
export const BACKEND_NODE_RS = '@node-rs/argon2';

/** @type {string} */
let backend = builtinArgon2 ? BACKEND_BUILTIN : BACKEND_NODE_RS;

/** Which argon2id implementation hashPassword and verify use: 'node:crypto' or '@node-rs/argon2'. */
export function argon2Backend() {
  return backend;
}

/**
 * Tests only: run argon2id through one backend. Throws if node:crypto has no argon2 (Node before 24.7).
 * @param {string} name BACKEND_BUILTIN or BACKEND_NODE_RS
 */
export function _useArgon2Backend(name) {
  if (name === BACKEND_BUILTIN && !builtinArgon2) throw new Error('node:crypto has no argon2 before Node 24.7');
  if (name !== BACKEND_BUILTIN && name !== BACKEND_NODE_RS) throw new Error(`unknown argon2 backend ${name}`);
  backend = name;
}

/**
 * A package the module needs is not installed. verify() throws this instead of answering "wrong password".
 * @param {string} pkg
 * @param {unknown} cause
 */
function missing(pkg, cause) {
  const why = pkg === BACKEND_NODE_RS ? 'Node before 24.7 has no built-in argon2; add @node-rs/argon2' : `add ${pkg}`;
  return Object.assign(new Error(`aon-signin: ${why} to the app's dependencies`), { code: 'AON_SIGNIN_MISSING_PACKAGE', cause });
}

/** @type {Promise<any> | undefined} */
let nodeRs;
/** @type {Promise<any> | undefined} */
let bcryptjs;

const loadNodeRs = () =>
  (nodeRs ??= import('@node-rs/argon2').then(
    (m) => m.default ?? m,
    (e) => {
      nodeRs = undefined;
      throw missing(BACKEND_NODE_RS, e);
    },
  ));
const loadBcrypt = () =>
  (bcryptjs ??= import('bcryptjs').then(
    (m) => m.default ?? m,
    (e) => {
      bcryptjs = undefined;
      throw missing('bcryptjs', e);
    },
  ));

// Password limits (S-PASS-4).
export const MIN_PASSWORD_LEN = 12; // characters (code points)
export const MAX_PASSWORD_LEN = 256; // bytes (UTF-8)

/**
 * Reports whether pw may be used as a new password (S-PASS-4).
 * @param {string} pw
 * @returns {Error | null} null when the password is allowed; otherwise an Error with code
 *   'PASSWORD_SHORT' or 'PASSWORD_LONG' and a message that can be shown to the user.
 */
export function checkPolicy(pw) {
  if ([...pw].length < MIN_PASSWORD_LEN) {
    return Object.assign(new Error(`use at least ${MIN_PASSWORD_LEN} characters`), { code: 'PASSWORD_SHORT' });
  }
  if (Buffer.byteLength(pw, 'utf8') > MAX_PASSWORD_LEN) {
    return Object.assign(new Error(`use at most ${MAX_PASSWORD_LEN} bytes`), { code: 'PASSWORD_LONG' });
  }
  return null;
}

/** @param {Buffer} b */
const b64 = (b) => b.toString('base64').replace(/=+$/, '');

/**
 * Reads standard or passlib "adapted" base64 ('.' for '+'), with or without padding.
 * Strict: returns null for any other character (Buffer.from would silently skip them).
 * @param {string} s
 * @returns {Buffer | null}
 */
function decodeB64(s) {
  s = s.replaceAll('.', '+').replace(/=+$/, '');
  if (!/^[A-Za-z0-9+/]*$/.test(s) || s.length % 4 === 1) return null;
  return Buffer.from(s, 'base64');
}

/**
 * @param {string} pw
 * @param {Buffer} salt
 * @param {number} m
 * @param {number} t
 * @param {number} p
 * @param {number} keyLen
 */
async function argonKey(pw, salt, m, t, p, keyLen) {
  if (backend === BACKEND_BUILTIN && builtinArgon2) {
    // node:crypto argon2 always uses version 0x13, the "v=19" in the PHC string (verifyArgon refuses any other).
    const message = Buffer.from(pw, 'utf8');
    return /** @type {Buffer} */ (await builtinArgon2('argon2id', { message, nonce: salt, memory: m, passes: t, parallelism: p, tagLength: keyLen }));
  }
  const argon2 = await loadNodeRs();
  return argon2.hashRaw(pw, {
    algorithm: ALGORITHM_ARGON2ID,
    version: VERSION_0X13,
    memoryCost: m,
    timeCost: t,
    parallelism: p,
    outputLen: keyLen,
    salt,
  });
}

/**
 * Returns an argon2id PHC string for pw (S-PASS-1). Call checkPolicy first for new passwords.
 * @param {string} pw
 * @returns {Promise<string>}
 */
export async function hashPassword(pw) {
  const salt = randomBytes(ARGON_SALT_LEN);
  const key = await argonKey(pw, salt, ARGON_MEMORY, ARGON_TIME, ARGON_THREADS, ARGON_KEY_LEN);
  return `$argon2id$v=19$m=${ARGON_MEMORY},t=${ARGON_TIME},p=${ARGON_THREADS}$${b64(salt)}$${b64(key)}`;
}

/** @type {Promise<string> | undefined} */
let dummyHash;

/**
 * Spends the same time as a real argon2id check. Call it when the user does not exist (S-PASS-5).
 * @param {string} pw
 * @returns {Promise<void>}
 */
export async function verifyDummy(pw) {
  dummyHash ??= hashPassword('aon-signin dummy password');
  await verify(pw, await dummyHash);
}

/**
 * Checks pw against a stored hash in any supported format (S-PASS-2).
 * needsRehash is true when the hash should be replaced with hashPassword(pw) after a successful
 * sign-in (S-PASS-3). A broken or unknown hash gives { ok: false }. It throws only when a package it
 * needs is missing (error code 'AON_SIGNIN_MISSING_PACKAGE'), so a setup mistake is not taken for a wrong password.
 *
 * With maxCost (S-PASS-6, S-PASS-7: the stored hash may come from code the app does not trust), only
 * argon2id is accepted, and a hash whose memory, time or threads is above maxCost, or whose salt or key
 * is longer than 64 bytes, gives { ok: false } before any cost is spent.
 * @param {string} pw
 * @param {string} stored
 * @param {{ maxCost?: { memory: number, time: number, threads: number } }} [options]
 * @returns {Promise<{ ok: boolean, needsRehash: boolean }>}
 */
export async function verify(pw, stored, { maxCost } = {}) {
  const no = { ok: false, needsRehash: false };
  if (typeof pw !== 'string' || typeof stored !== 'string') return no;
  if (Buffer.byteLength(pw, 'utf8') > MAX_PASSWORD_LEN * 4) return no;
  if (maxCost && !withinCost(stored, maxCost)) return no;
  try {
    if (stored.startsWith('$argon2id$')) return await verifyArgon(pw, stored);
    if (/^\$2[aby]\$/.test(stored)) {
      // $2y$ (PHP) is the same algorithm as $2b$; bcryptjs only knows $2a$ and $2b$.
      const bcrypt = await loadBcrypt();
      const ok = await bcrypt.compare(pw, stored.replace(/^\$2y\$/, '$2b$'));
      return { ok, needsRehash: true };
    }
    if (stored.startsWith('$scrypt$')) return { ok: await verifyScrypt(pw, stored), needsRehash: true };
    if (stored.startsWith('$pbkdf2-sha256$') || stored.startsWith('$pbkdf2-sha512$')) {
      return { ok: await verifyPBKDF2(pw, stored), needsRehash: true };
    }
  } catch (e) {
    if (/** @type {any} */ (e)?.code === 'AON_SIGNIN_MISSING_PACKAGE') throw e;
    return no;
  }
  return no;
}

/**
 * Whether stored is an argon2id hash within maxCost (S-PASS-7).
 * @param {string} stored
 * @param {{ memory: number, time: number, threads: number }} maxCost
 */
function withinCost(stored, maxCost) {
  const parts = stored.split('$');
  if (!stored.startsWith('$argon2id$') || parts.length !== 6) return false;
  const mtp = params(parts[3], ['m', 't', 'p']);
  if (!mtp) return false;
  const [m, t, p] = mtp;
  if (m > maxCost.memory || t > maxCost.time || p > maxCost.threads) return false;
  const salt = decodeB64(parts[4]);
  const key = decodeB64(parts[5]);
  return Boolean(salt && key && salt.length <= 64 && key.length <= 64);
}

/**
 * Reads "a=1,b=2,c=3" with exactly the given names, in order, as positive integers.
 * @param {string} s
 * @param {string[]} names
 * @returns {number[] | null}
 */
function params(s, names) {
  const parts = s.split(',');
  if (parts.length !== names.length) return null;
  const out = [];
  for (let i = 0; i < names.length; i++) {
    const m = new RegExp(`^${names[i]}=(\\d{1,10})$`).exec(parts[i]);
    if (!m) return null;
    out.push(Number(m[1]));
  }
  return out;
}

/**
 * @param {Buffer} a
 * @param {Buffer} b
 */
const sameBytes = (a, b) => a.length === b.length && timingSafeEqual(a, b);

/**
 * @param {string} pw
 * @param {string} stored
 */
async function verifyArgon(pw, stored) {
  // $argon2id$v=19$m=..,t=..,p=..$salt$key
  const no = { ok: false, needsRehash: false };
  const parts = stored.split('$');
  if (parts.length !== 6 || parts[2] !== 'v=19') return no;
  const mtp = params(parts[3], ['m', 't', 'p']);
  if (!mtp) return no;
  const [m, t, p] = mtp;
  if (m === 0 || t === 0 || p === 0 || p > 255) return no;
  const salt = decodeB64(parts[4]);
  const want = decodeB64(parts[5]);
  if (!salt || !want || want.length === 0) return no;
  const got = await argonKey(pw, salt, m, t, p, want.length);
  const ok = sameBytes(got, want);
  const weak = m < ARGON_MEMORY || t < ARGON_TIME || p < ARGON_THREADS || want.length < ARGON_KEY_LEN;
  return { ok, needsRehash: ok && weak };
}

/**
 * @param {string} pw
 * @param {string} stored
 */
async function verifyScrypt(pw, stored) {
  // $scrypt$ln=16,r=8,p=1$salt$key
  const parts = stored.split('$');
  if (parts.length !== 5) return false;
  const lnrp = params(parts[2], ['ln', 'r', 'p']);
  if (!lnrp) return false;
  const [ln, r, p] = lnrp;
  if (ln < 1 || ln > 30 || r < 1 || p < 1) return false;
  const salt = decodeB64(parts[3]);
  const want = decodeB64(parts[4]);
  if (!salt || !want || want.length === 0) return false;
  const N = 2 ** ln;
  // Node refuses more than 32 MiB by default; ln=16,r=8 needs 64 MiB.
  const maxmem = 128 * N * r * p + 32 * 1024 * 1024;
  const got = /** @type {Buffer} */ (await scryptAsync(pw, salt, want.length, { N, r, p, maxmem }));
  return sameBytes(got, want);
}

/**
 * @param {string} pw
 * @param {string} stored
 */
async function verifyPBKDF2(pw, stored) {
  // $pbkdf2-sha512$310000$salt$key (passlib adapted base64)
  const parts = stored.split('$');
  if (parts.length !== 5) return false;
  const digest = { 'pbkdf2-sha256': 'sha256', 'pbkdf2-sha512': 'sha512' }[parts[1]];
  if (!digest || !/^\d{1,8}$/.test(parts[2])) return false;
  const iter = Number(parts[2]);
  if (iter < 1 || iter > 10_000_000) return false;
  const salt = decodeB64(parts[3]);
  const want = decodeB64(parts[4]);
  if (!salt || !want || want.length === 0) return false;
  const got = await pbkdf2Async(pw, salt, iter, want.length, digest);
  return sameBytes(got, want);
}
