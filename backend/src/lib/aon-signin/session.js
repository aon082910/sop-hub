// Session and API tokens and the session cookie (S-SESS-*, S-TOK-1). Port of go/signin/session.go.
// The Origin checks of that file live in net.js (Proxies.checkOrigin, Proxies.checkWrite).

import { randomBytes, createHash } from 'node:crypto';

/** The longest a browser session may last, in seconds (S-SESS-4). */
export const SESSION_MAX_AGE = 30 * 24 * 60 * 60;

/**
 * Returns a random 32-byte token, base64url without padding (S-SESS-1, S-TOK-1).
 * Make a new one at every sign-in (S-SESS-5). Sessions are never JWTs (S-SESS-6).
 * @param {string} [prefix] prepended as is, for API tokens ("hh_"); leave out for sessions
 */
export function newToken(prefix = '') {
  return prefix + randomBytes(32).toString('base64url');
}

/**
 * What the server stores instead of the token: SHA-256, hex (S-SESS-3).
 * @param {string} token
 */
export function hashToken(token) {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

const COOKIE_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const COOKIE_VALUE = /^[!#$%&'()*+\-./0-9:<=>?@A-Z[\]^_`a-z{|}~]*$/;

/**
 * Builds the Set-Cookie header value for the session cookie (S-SESS-1, S-SESS-2):
 * HttpOnly, SameSite=Lax, Path=/, Secure when the request came over HTTPS (Proxies.isHttps).
 * maxAge is in SECONDS (Express res.cookie uses milliseconds: do not mix them).
 * maxAge <= 0 deletes the cookie.
 *
 *   res.setHeader('Set-Cookie', sessionCookie('sid', token, proxies.isHttps(info), SESSION_MAX_AGE));
 *
 * @param {string} name
 * @param {string} token
 * @param {boolean} secure
 * @param {number} maxAge seconds
 * @returns {string}
 */
export function sessionCookie(name, token, secure, maxAge) {
  if (!COOKIE_NAME.test(name)) throw new TypeError('signin: bad cookie name');
  let value = token;
  let age = Math.floor(maxAge);
  if (!(age > 0)) {
    value = '';
    age = 0;
  }
  if (!COOKIE_VALUE.test(value)) throw new TypeError('signin: bad cookie value');
  let c = `${name}=${value}; Path=/; Max-Age=${age}; HttpOnly; SameSite=Lax`;
  if (secure) c += '; Secure';
  return c;
}
