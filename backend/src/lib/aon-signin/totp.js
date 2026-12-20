// Authenticator codes (RFC 6238 TOTP) and backup codes (S-2FA-1, S-2FA-2, S-2FA-4).
// Port of go/signin/totp.go.

import { createHmac, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { CROCKFORD, displayCode, normalizeCode } from './setup.js';

/** TOTP settings (S-2FA-1): HMAC-SHA-1, 6 digits, 30-second steps, one step of drift each way. */
export const TOTP_DIGITS = 6;
export const TOTP_PERIOD = 30;
export const TOTP_SKEW = 1;
export const TOTP_SECRET_BYTES = 20;

/** How many backup codes one set has (S-2FA-4). */
export const BACKUP_CODE_COUNT = 10;

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** @param {Buffer} b */
function b32encode(b) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of b) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

/**
 * Reads base32 in any case, with or without padding and spaces. null when it is not base32.
 * @param {string} secret
 * @returns {Buffer | null}
 */
function decodeSecret(secret) {
  const s = String(secret ?? '').replace(/ /g, '').toUpperCase().replace(/=+$/, '');
  if (s === '' || [1, 3, 6].includes(s.length % 8)) return null;
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of s) {
    const v = B32.indexOf(ch);
    if (v < 0) return null;
    value = ((value << 5) | v) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** A new random secret, base32 without padding (S-2FA-1). Show it once (S-2FA-2). */
export function newTOTPSecret() {
  return b32encode(randomBytes(TOTP_SECRET_BYTES));
}

/**
 * RFC 4226 with a choice of hash and digits (RFC 6238 appendix B uses 8 digits and SHA-256/512 too).
 * @param {Buffer} key
 * @param {number} counter
 * @param {number} [digits]
 * @param {string} [alg] 'sha1', 'sha256' or 'sha512'
 */
export function _hotp(key, counter, digits = TOTP_DIGITS, alg = 'sha1') {
  const c = Buffer.alloc(8);
  c.writeBigUInt64BE(BigInt(counter));
  const mac = createHmac(alg, key).update(c).digest();
  const off = mac[mac.length - 1] & 0x0f;
  const n = (mac.readUInt32BE(off) & 0x7fffffff) % 10 ** digits;
  return String(n).padStart(digits, '0');
}

/**
 * The RFC 6238 time step of a Unix time in seconds (now if left out).
 * @param {number} [at]
 */
export function totpStep(at) {
  return Math.floor((at ?? Date.now() / 1000) / TOTP_PERIOD);
}

/**
 * The 6-digit code of secret at a Unix time in seconds (now if left out); "" if the secret is not base32.
 * @param {string} secret
 * @param {number} [at]
 */
export function totpCode(secret, at) {
  const key = decodeSecret(secret);
  return key ? _hotp(key, totpStep(at)) : '';
}

/**
 * Checks code against secret (S-2FA-1). Accepts the current step and one step before or after, but only
 * a step later than lastStep (the step of the last accepted code, 0 if none), so a code works once.
 * Returns the code's step (save it as the new lastStep in the same write that accepts the code), or null.
 * @param {string} secret
 * @param {string} code
 * @param {number} [lastStep]
 * @param {number} [now] Unix time in seconds
 * @returns {number | null}
 */
export function totpVerify(secret, code, lastStep = 0, now) {
  const c = String(code ?? '').replace(/ /g, '');
  if (!/^[0-9]{6}$/.test(c)) return null;
  const key = decodeSecret(secret);
  if (!key) return null;
  const cur = totpStep(now);
  /** @type {number | null} */
  let found = null;
  for (let s = cur - TOTP_SKEW; s <= cur + TOTP_SKEW; s++) {
    if (s <= lastStep || s < 0) continue;
    if (timingSafeEqual(Buffer.from(_hotp(key, s)), Buffer.from(c)) && found === null) found = s;
  }
  return found;
}

/**
 * Percent-encodes everything except RFC 3986 unreserved characters (same output in every module).
 * @param {string} s
 */
function pct(s) {
  let out = '';
  for (const b of Buffer.from(String(s), 'utf8')) {
    const ch = String.fromCharCode(b);
    out += /[A-Za-z0-9\-._~]/.test(ch) ? ch : `%${b.toString(16).toUpperCase().padStart(2, '0')}`;
  }
  return out;
}

/**
 * The otpauth:// address for an authenticator app (S-2FA-2), usually shown as a QR code.
 * @param {string} issuer
 * @param {string} account
 * @param {string} secret
 */
export function totpURI(issuer, account, secret) {
  return `otpauth://totp/${pct(issuer)}:${pct(account)}?secret=${pct(secret)}&issuer=${pct(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

/**
 * What the app stores for a backup code: SHA-256 (hex) after normalizeCode (S-2FA-4).
 * @param {string} code
 */
export function hashBackupCode(code) {
  return createHash('sha256').update(normalizeCode(code), 'utf8').digest('hex');
}

/**
 * A set of BACKUP_CODE_COUNT codes (S-2FA-4): codes to show once, hashes to store.
 * @returns {{ codes: string[], hashes: string[] }}
 */
export function newBackupCodes() {
  const codes = [];
  const hashes = [];
  for (let i = 0; i < BACKUP_CODE_COUNT; i++) {
    const raw = [...randomBytes(16)].map((b) => CROCKFORD[b & 31]).join(''); // 80 bits
    codes.push(displayCode(raw));
    hashes.push(hashBackupCode(raw));
  }
  return { codes, hashes };
}

/**
 * Checks code against the stored hashes in constant time (S-2FA-4). On success save `rest` in the same
 * write. The input array is not changed.
 * @param {string} code
 * @param {string[]} hashes
 * @returns {{ ok: boolean, rest: string[] }}
 */
export function useBackupCode(code, hashes) {
  const n = normalizeCode(String(code ?? ''));
  if (n.length !== 16 || [...n].some((ch) => !CROCKFORD.includes(ch))) return { ok: false, rest: [...hashes] };
  const h = Buffer.from(hashBackupCode(n));
  let hit = -1;
  hashes.forEach((s, i) => {
    const b = Buffer.from(String(s));
    if (b.length === h.length && timingSafeEqual(b, h) && hit < 0) hit = i;
  });
  if (hit < 0) return { ok: false, rest: [...hashes] };
  return { ok: true, rest: [...hashes.slice(0, hit), ...hashes.slice(hit + 1)] };
}
