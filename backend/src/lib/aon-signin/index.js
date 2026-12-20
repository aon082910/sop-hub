// aon-signin: Node reference module of the AoN Sign-In Spec (SPEC.md in the repo root).
// Port of the Go module in go/signin. Rule IDs such as S-PASS-1 point at the spec.

export {
  hashPassword,
  verify,
  verifyDummy,
  checkPolicy,
  argon2Backend,
  ARGON_MEMORY,
  ARGON_TIME,
  ARGON_THREADS,
  MIN_PASSWORD_LEN,
  MAX_PASSWORD_LEN,
} from './hash.js';
export { SetupCode, SetupBusyError, normalizeCode, displayCode, CROCKFORD, MAX_SETUP_TRIES } from './setup.js';
export { Proxies, FORWARDING_HEADERS, getHeader, peerIP, isPrivate, fromNode } from './net.js';
export { newToken, hashToken, sessionCookie, SESSION_MAX_AGE } from './session.js';
export { Limiter, limitKey } from './limit.js';
