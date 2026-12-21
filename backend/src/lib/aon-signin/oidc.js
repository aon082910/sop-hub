// Single sign-on with OpenID Connect (S-OIDC-1 to S-OIDC-10). Port of go/signin/oidc.go.
//
// This file does no HTTP (sso.js, optional, does). Without it the app fetches the discovery document (check it with checkDiscovery), posts
// tokenForm(...) to the token endpoint, and checks the answer's id_token with checkIDToken.

import { createHash, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import { hashToken, newToken } from './session.js';

/** S-OIDC-2: pending sign-ins live 10 minutes (seconds). */
export const OIDC_STATE_TTL = 10 * 60;
/** S-OIDC-5: clock drift allowed (seconds). */
export const OIDC_LEEWAY = 60;
export const OIDC_MAX_ID_TOKEN = 16 << 10;
export const OIDC_MAX_PENDING = 1000;
export const OIDC_DEFAULT_SCOPE = 'openid profile email';
/** Username part of the limiter key for OIDC start and callback (S-OIDC-10): limitKey(client, SSO_LIMIT_NAME). */
export const SSO_LIMIT_NAME = '(single sign-on)';

/**
 * Every OIDC check throws this. kind says which rule failed: "config", "state", "provider", "binding",
 * "code", "malformed", "alg", "iss", "aud", "azp", "exp", "iat", "nbf", "nonce", "sub", "endpoint",
 * "discovery", "full", "id_token" (2.0.1: the token answer has no id_token, idTokenFrom), "token" (2.1,
 * sso.js: the token endpoint could not be reached or refused). The message holds no code, token, state or
 * nonce (S-LOG-1).
 */
export class OIDCError extends Error {
  /** @param {string} kind */
  constructor(kind) {
    super(`aon-signin: OIDC sign-in refused (${kind})`);
    this.name = 'OIDCError';
    this.kind = kind;
  }
}

/**
 * The S256 code challenge of a code verifier (RFC 7636).
 * @param {string} verifier
 */
export function pkceChallenge(verifier) {
  return createHash('sha256').update(verifier, 'ascii').digest('base64url');
}

/** @param {string} host */
function loopbackHost(host) {
  if (host.toLowerCase() === 'localhost') return true;
  let h = host;
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  if (isIP(h) === 4) return h.split('.')[0] === '127';
  if (isIP(h) === 6) {
    const lower = h.toLowerCase();
    if (lower === '::1' || /^0*:0*:0*:0*:0*:0*:0*:0*1$/.test(lower)) return true;
    const m = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(lower);
    return Boolean(m && m[1].split('.')[0] === '127');
  }
  return false;
}

/**
 * The endpoint rule of S-OIDC-5 and S-OIDC-6: https, or http to a loopback host; a host; no user name,
 * password or fragment. Throws OIDCError("endpoint").
 * @param {string} url
 */
export function checkEndpoint(url) {
  const raw = String(url ?? '');
  const m = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)/.exec(raw);
  if (!m || raw.includes('#')) throw new OIDCError('endpoint');
  const scheme = m[1].toLowerCase();
  const authority = m[2];
  if (authority === '' || authority.includes('@')) throw new OIDCError('endpoint');
  const host = authority.startsWith('[') ? authority.slice(0, authority.indexOf(']') + 1) : authority.replace(/:\d*$/, '');
  if (host === '' || host === '[]') throw new OIDCError('endpoint');
  if (scheme === 'https') return;
  if (scheme === 'http' && loopbackHost(host)) return;
  throw new OIDCError('endpoint');
}

/** @param {string} s */
const trimIssuer = (s) => String(s).replace(/\/+$/, '');

/**
 * The account key of an outside identity: "<issuer>|<sub>", issuer without trailing "/" (S-OIDC-7).
 * @param {string} issuer
 * @param {string} sub
 */
export function subjectKey(issuer, sub) {
  return `${trimIssuer(issuer)}|${sub}`;
}

/**
 * Checks a provider's discovery document (S-OIDC-6). Throws OIDCError("discovery").
 * @param {string} issuer
 * @param {Record<string, unknown>} doc
 */
export function checkDiscovery(issuer, doc) {
  const iss = doc?.issuer;
  if (typeof iss !== 'string' || trimIssuer(iss) !== trimIssuer(issuer)) throw new OIDCError('discovery');
  for (const k of ['authorization_endpoint', 'token_endpoint', 'userinfo_endpoint']) {
    if (k === 'userinfo_endpoint' && !(k in doc)) continue;
    const v = doc[k];
    try {
      if (typeof v !== 'string') throw new OIDCError('endpoint');
      checkEndpoint(v);
    } catch {
      throw new OIDCError('discovery');
    }
  }
}

/** @param {string} p */
function part(p) {
  if (!/^[A-Za-z0-9_-]*$/.test(p) || p.length % 4 === 1) throw new OIDCError('malformed');
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(p, 'base64url'));
    return JSON.parse(text);
  } catch {
    throw new OIDCError('malformed');
  }
}

/** @param {unknown} v */
const isObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
/** @param {unknown} v */
const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);

/**
 * @typedef {object} IDClaims
 * @property {string} issuer configured issuer without trailing "/"
 * @property {string} subject the sub claim
 * @property {string} key subjectKey(issuer, subject)
 * @property {Record<string, unknown>} claims all claims, for email, preferred_username, amr ...
 */

/**
 * Checks an ID token from the token endpoint (S-OIDC-5). Throws OIDCError. Its signature is not checked:
 * the token came straight from the token endpoint over TLS (OIDC Core 3.1.3.7), so that endpoint must pass
 * checkEndpoint. nonce is the pending sign-in's nonce.
 * @param {string} idToken
 * @param {string} issuer
 * @param {string} clientId
 * @param {string} nonce
 * @param {number} [now] Unix time in seconds
 * @returns {IDClaims}
 */
export function checkIDToken(idToken, issuer, clientId, nonce, now) {
  if (typeof idToken !== 'string' || idToken === '' || idToken.length > OIDC_MAX_ID_TOKEN) throw new OIDCError('malformed');
  const parts = idToken.split('.');
  if (parts.length !== 3) throw new OIDCError('malformed');
  const header = part(parts[0]);
  const c = part(parts[1]);
  if (!isObject(header) || !isObject(c)) throw new OIDCError('malformed');
  const alg = header.alg;
  if (typeof alg !== 'string' || alg === '' || alg.toLowerCase() === 'none') throw new OIDCError('alg');
  if (typeof c.iss !== 'string' || trimIssuer(c.iss) !== trimIssuer(issuer)) throw new OIDCError('iss');
  /** @type {unknown[]} */
  let auds;
  if (typeof c.aud === 'string') auds = [c.aud];
  else if (Array.isArray(c.aud) && c.aud.every((a) => typeof a === 'string')) auds = c.aud;
  else throw new OIDCError('aud');
  if (!clientId || !auds.includes(clientId)) throw new OIDCError('aud');
  const hasAzp = Object.hasOwn(c, 'azp');
  if (auds.length > 1 && !hasAzp) throw new OIDCError('azp');
  if (hasAzp && c.azp !== clientId) throw new OIDCError('azp');
  const t = now ?? Date.now() / 1000;
  const exp = num(c.exp);
  if (exp === null || t > exp + OIDC_LEEWAY) throw new OIDCError('exp');
  const iat = num(c.iat);
  if (iat === null || iat > t + OIDC_LEEWAY) throw new OIDCError('iat');
  if (Object.hasOwn(c, 'nbf')) {
    const nbf = num(c.nbf);
    if (nbf === null || nbf > t + OIDC_LEEWAY) throw new OIDCError('nbf');
  }
  const got = Buffer.from(typeof c.nonce === 'string' ? c.nonce : '', 'utf8');
  const want = Buffer.from(String(nonce ?? ''), 'utf8');
  if (want.length === 0 || got.length !== want.length || !timingSafeEqual(got, want)) throw new OIDCError('nonce');
  const sub = c.sub;
  if (typeof sub !== 'string' || sub === '' || [...sub].length > 255) throw new OIDCError('sub');
  const iss = trimIssuer(issuer);
  return { issuer: iss, subject: sub, key: subjectKey(iss, sub), claims: c };
}

/**
 * @typedef {object} OIDCStart
 * @property {string} url send the browser here
 * @property {string} binding put this in a cookie: sessionCookie(name, binding, secure, OIDC_STATE_TTL),
 *   a name other than the session cookie (S-OIDC-3)
 */

/**
 * @typedef {object} OIDCCallback
 * @property {string} code
 * @property {string} verifier
 * @property {string} nonce
 * @property {string} redirectUrl
 * @property {string} link the account given to startLink, or "" for a sign-in started with start() (S-OIDC-8)
 */

/**
 * @param {URLSearchParams | Record<string, unknown>} query
 * @param {string} name
 */
function queryValue(query, name) {
  if (!query) return '';
  let v = typeof (/** @type {any} */ (query).get) === 'function' ? /** @type {any} */ (query).get(name) : /** @type {any} */ (query)[name];
  if (Array.isArray(v)) v = v[0];
  return v == null ? '' : String(v);
}

/**
 * The id_token of the token endpoint's decoded JSON answer (S-OIDC-5). A missing, empty or non-string
 * id_token throws OIDCError("id_token"): the sign-in fails. Pass the result to checkIDToken.
 * @param {Record<string, unknown> | null | undefined} answer
 * @returns {string}
 */
export function idTokenFrom(answer) {
  const v = answer && typeof answer === 'object' && !Array.isArray(answer) && Object.hasOwn(answer, 'id_token') ? answer.id_token : undefined;
  if (typeof v !== 'string' || v === '') throw new OIDCError('id_token');
  return v;
}

/**
 * Whether an SSO sign-in must still pass the app's own second step (S-OIDC-8, S-OIDC-10, 2.0.1). Only a
 * hand-bound admin account does, and only while the app setting OIDC_PROVIDER_2FA (providerTwoFactor; off by
 * default) is off. Turn that setting on only when the app's client at the provider requires the provider's
 * second factor (Authelia: authorization_policy: two_factor). Other SSO accounts never do. admin means "this key
 * was bound by hand" (2.0.2), not "the account is an admin now": pass true for every hand-bound key, so a demoted
 * admin keeps the second step.
 * @param {boolean} admin
 * @param {boolean} providerTwoFactor
 * @returns {boolean}
 */
export function ssoNeedsSecondStep(admin, providerTwoFactor) {
  return admin === true && providerTwoFactor !== true;
}

/** One provider configuration plus its pending sign-ins (S-OIDC-1 to S-OIDC-4). */
export class OIDC {
  /** @type {Map<string, { verifier: string, nonce: string, binding: string, link: string, expires: number }>} */
  #pending = new Map();

  /**
   * @param {object} cfg
   * @param {string} cfg.issuer OIDC_ISSUER, for example https://authelia.aonserver.com
   * @param {string} cfg.clientId OIDC_CLIENT_ID
   * @param {string} cfg.redirectUrl OIDC_REDIRECT_URL: the full callback address registered at the provider (S-OIDC-9)
   * @param {string} cfg.authorizationEndpoint from discovery
   * @param {string[]} [cfg.scopes] default openid profile email
   * @param {number} [cfg.max] pending sign-ins (default 1000)
   * @param {() => number} [cfg.now] Unix time in seconds
   */
  constructor({ issuer, clientId, redirectUrl, authorizationEndpoint, scopes, max = OIDC_MAX_PENDING, now }) {
    this.issuer = issuer;
    this.clientId = clientId;
    this.redirectUrl = redirectUrl;
    this.authorizationEndpoint = authorizationEndpoint;
    this.scopes = scopes;
    this.max = max;
    this.now = now ?? (() => Date.now() / 1000);
  }

  #scope() {
    if (!this.scopes || this.scopes.length === 0) return OIDC_DEFAULT_SCOPE;
    return this.scopes.includes('openid') ? this.scopes.join(' ') : null;
  }

  /**
   * Makes a new sign-in (S-OIDC-1 to S-OIDC-3). Throws OIDCError("config") or OIDCError("full").
   * @returns {OIDCStart}
   */
  start() {
    return this.#start('');
  }

  /**
   * Starts a link round-trip for a signed-in account (S-OIDC-8 hand bind): the same flow as start(), but
   * the callback returns link = account. The app binds the ID token's key to that account only if the
   * session making the callback is still that account; it makes no new session. An empty account throws
   * OIDCError("config").
   * @param {string} account
   * @returns {OIDCStart}
   */
  startLink(account) {
    if (typeof account !== 'string' || account === '') throw new OIDCError('config');
    return this.#start(account);
  }

  /** @param {string} link */
  #start(link) {
    const scope = this.#scope();
    try {
      checkEndpoint(this.issuer);
      checkEndpoint(this.authorizationEndpoint);
    } catch {
      throw new OIDCError('config');
    }
    if (scope === null || !this.clientId || !/^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]+/.test(String(this.redirectUrl ?? ''))) {
      throw new OIDCError('config');
    }
    const [state, nonce, verifier, binding] = [newToken(), newToken(), newToken(), newToken()];
    const now = this.now();
    if (this.#pending.size >= this.max) {
      for (const [k, p] of this.#pending) if (now >= p.expires) this.#pending.delete(k);
      if (this.#pending.size >= this.max) throw new OIDCError('full');
    }
    this.#pending.set(state, { verifier, nonce, binding: hashToken(binding), link, expires: now + OIDC_STATE_TTL });
    const q = new URLSearchParams({
      response_type: 'code',
      client_id: this.clientId,
      redirect_uri: this.redirectUrl,
      scope,
      state,
      nonce,
      code_challenge: pkceChallenge(verifier),
      code_challenge_method: 'S256',
    });
    const sep = this.authorizationEndpoint.includes('?') ? '&' : '?';
    return { url: this.authorizationEndpoint + sep + q.toString(), binding };
  }

  /**
   * Checks the provider's return (S-OIDC-4). query is the callback's query (URLSearchParams or an object,
   * as Express req.query); binding is the binding cookie's value ("" if missing). The pending sign-in is
   * used up whatever the outcome. Throws OIDCError.
   * @param {URLSearchParams | Record<string, unknown>} query
   * @param {string} binding
   * @returns {OIDCCallback}
   */
  callback(query, binding) {
    const state = queryValue(query, 'state');
    const p = state ? this.#pending.get(state) : undefined;
    if (p) this.#pending.delete(state);
    if (!p || this.now() >= p.expires) throw new OIDCError('state');
    if (queryValue(query, 'error')) throw new OIDCError('provider');
    const b = String(binding ?? '');
    if (!b || !timingSafeEqual(Buffer.from(hashToken(b)), Buffer.from(p.binding))) throw new OIDCError('binding');
    const code = queryValue(query, 'code');
    if (!code) throw new OIDCError('code');
    return { code, verifier: p.verifier, nonce: p.nonce, redirectUrl: this.redirectUrl, link: p.link };
  }

  /**
   * The body of the token request (S-OIDC-4). A confidential client adds its secret from its settings.
   * @param {OIDCCallback} cb
   */
  tokenForm(cb) {
    return new URLSearchParams({
      grant_type: 'authorization_code',
      code: cb.code,
      redirect_uri: cb.redirectUrl,
      client_id: this.clientId,
      code_verifier: cb.verifier,
    });
  }

  /**
   * checkIDToken with this provider's issuer and client ID.
   * @param {string} idToken
   * @param {OIDCCallback} cb
   */
  checkIDToken(idToken, cb) {
    return checkIDToken(idToken, this.issuer, this.clientId, cb.nonce, this.now());
  }
}
