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
export { Proxies, FORWARDING_HEADERS, MACHINE_HEADERS, getHeader, peerIP, isPrivate, isMachine, machineOf, fromNode } from './net.js';
export { newToken, hashToken, sessionCookie, SESSION_MAX_AGE } from './session.js';
export { Limiter, limitKey } from './limit.js';
// 2.0: second step (TOTP, backup codes) and single sign-on (OpenID Connect).
export {
  newTOTPSecret,
  totpCode,
  totpStep,
  totpVerify,
  totpURI,
  newBackupCodes,
  hashBackupCode,
  useBackupCode,
  TOTP_DIGITS,
  TOTP_PERIOD,
  BACKUP_CODE_COUNT,
} from './totp.js';
export { SecondStep, StepEndedError, StepBusyError, PendingFullError, SECOND_STEP_TTL, MAX_SECOND_STEP_TRIES } from './step.js';
export {
  OIDC,
  OIDCError,
  checkIDToken,
  idTokenFrom,
  ssoNeedsSecondStep,
  checkEndpoint,
  checkDiscovery,
  subjectKey,
  pkceChallenge,
  OIDC_STATE_TTL,
  SSO_LIMIT_NAME,
} from './oidc.js';
