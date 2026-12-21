// Optional part (2.1): the HTTP side of single sign-on (S-OIDC-11). Port of go/signin/sso.go.
//
// index.js does not export it: an app with single sign-on imports './lib/aon-signin/sso.js'. No packages: it
// uses node:crypto (through oidc.js) and Node's own fetch. It reads the provider's discovery document, builds
// the binding cookie, posts to the token endpoint and checks the ID token. It knows no accounts and no
// limiter: the app decides which account a key belongs to (S-OIDC-7, S-OIDC-8) and counts tries (S-OIDC-10).

import { OIDC, OIDCError, OIDC_STATE_TTL, checkDiscovery, checkEndpoint, idTokenFrom } from './oidc.js';
import { sessionCookie } from './session.js';

/**
 * Default name of the binding cookie (S-OIDC-3). Browsers share cookies between ports of one host, so apps on
 * one server SHOULD each set their own.
 */
export const SSO_COOKIE = 'aon_oidc';
/** Time one provider request may take, in milliseconds. */
export const SSO_TIMEOUT_MS = 15 * 1000;
/** How long a discovery document is used before it is read again, in seconds. */
export const SSO_REFRESH = 6 * 60 * 60;
/** How long the last good document is used after a refresh failed, in seconds. */
export const SSO_RETRY = 60;
/** Longest provider answer that is read, in bytes. */
export const SSO_MAX_ANSWER = 64 << 10;

/**
 * @typedef {object} SSOConfig
 * @property {string} issuer OIDC_ISSUER, for example https://authelia.aonserver.com
 * @property {string} clientId OIDC_CLIENT_ID
 * @property {string} [clientSecret] OIDC_CLIENT_SECRET, "" for a public client; never in a log or a template (S-OIDC-9)
 * @property {string} redirectUrl OIDC_REDIRECT_URL: the full callback address registered at the provider
 * @property {string[]} [scopes] OIDC_SCOPES (optional); empty: openid profile email
 * @property {boolean} [providerTwoFactor] OIDC_PROVIDER_2FA (off by default): second argument of ssoNeedsSecondStep
 */

/**
 * Reads the OIDC_* settings (section 11).
 * @param {Record<string, string | undefined>} [env]
 * @returns {SSOConfig}
 */
export function ssoConfigFromEnv(env = process.env) {
  /** @param {string} k */
  const get = (k) => String(env[k] ?? '').trim();
  return {
    issuer: get('OIDC_ISSUER'),
    clientId: get('OIDC_CLIENT_ID'),
    clientSecret: get('OIDC_CLIENT_SECRET'),
    redirectUrl: get('OIDC_REDIRECT_URL'),
    scopes: get('OIDC_SCOPES').split(/[\s,]+/).filter(Boolean),
    providerTwoFactor: ['1', 'true', 'yes', 'on'].includes(get('OIDC_PROVIDER_2FA').toLowerCase()),
  };
}

/** @param {SSOConfig} c */
function problemOf(c) {
  if (!c.issuer || !c.clientId || !c.redirectUrl) return '';
  try {
    checkEndpoint(c.issuer);
  } catch {
    return 'OIDC_ISSUER must be an https address (http only to this machine)';
  }
  if (!/^https?:\/\/[^/?#]+/i.test(c.redirectUrl) || c.redirectUrl.includes('#') || !URL.canParse(c.redirectUrl)) {
    return 'OIDC_REDIRECT_URL must be the full callback address registered at the provider';
  }
  if (c.scopes?.length && !c.scopes.includes('openid')) return 'OIDC_SCOPES must contain openid';
  return '';
}

/** One provider: discovery, start, link start and callback. The client secret is in a private field, never printed. */
export class SSO {
  /** @type {OIDC} */
  #oidc;
  #secret;
  /** Token endpoint; "" until the first good document. */
  #token = '';
  #until = 0;
  /** @type {Promise<void> | null} the running discovery request; every caller waits for the same one */
  #running = null;

  /**
   * @param {SSOConfig} config
   * @param {object} [opts]
   * @param {string} [opts.cookie] name of the binding cookie
   * @param {(url: string, init: RequestInit) => Promise<Response>} [opts.fetch] for tests
   * @param {() => number} [opts.now] Unix time in seconds, for tests
   */
  constructor(config, { cookie = SSO_COOKIE, fetch = globalThis.fetch, now = () => Date.now() / 1000 } = {}) {
    const { issuer, clientId, clientSecret, redirectUrl, scopes, providerTwoFactor } = config;
    /** Why the settings cannot be used, or "". Log it at start: single sign-on is off until it is fixed. */
    this.problem = problemOf(config);
    /** Offer single sign-on only when this is true; else show no button and answer 404. */
    this.enabled = Boolean(issuer && clientId && redirectUrl) && this.problem === '';
    /** Second argument of ssoNeedsSecondStep. */
    this.providerTwoFactor = providerTwoFactor === true;
    this.issuer = issuer;
    this.cookie = cookie;
    this.now = now;
    this.fetch = fetch;
    this.#secret = clientSecret ?? '';
    this.#oidc = new OIDC({ issuer, clientId, redirectUrl, authorizationEndpoint: '', scopes, now: () => this.now() });
  }

  /**
   * One provider request: the JSON object of a 200 answer. It follows no redirect (S-OIDC-6).
   * @param {string} url
   * @param {RequestInit} [init]
   * @returns {Promise<Record<string, unknown>>}
   */
  async #request(url, init = {}) {
    const res = await this.fetch(url, {
      ...init,
      redirect: 'manual',
      signal: AbortSignal.timeout(SSO_TIMEOUT_MS), // holds for the body too
      headers: { accept: 'application/json', ...init.headers },
    });
    if (res.status !== 200 || !res.body) {
      await res.body?.cancel();
      throw new Error(`HTTP ${res.status}`);
    }
    /** @type {Uint8Array[]} */
    const parts = [];
    let size = 0;
    for await (const p of /** @type {AsyncIterable<Uint8Array>} */ (/** @type {unknown} */ (res.body))) {
      size += p.length;
      if (size > SSO_MAX_ANSWER) throw new Error('the answer is too long'); // leaving the loop cancels the body
      parts.push(p);
    }
    let doc;
    try {
      doc = JSON.parse(Buffer.concat(parts).toString('utf8'));
    } catch {
      // Not the parser's own message: it quotes the text, which may hold a token (S-LOG-1).
      throw new Error('the answer is not JSON');
    }
    if (typeof doc !== 'object' || doc === null || Array.isArray(doc)) throw new Error('the answer is not a JSON object');
    return doc;
  }

  async #readDiscovery() {
    try {
      const doc = await this.#request(`${this.issuer.replace(/\/+$/, '')}/.well-known/openid-configuration`);
      checkDiscovery(this.issuer, doc);
      this.#oidc.authorizationEndpoint = String(doc.authorization_endpoint);
      this.#token = String(doc.token_endpoint);
      this.#until = this.now() + SSO_REFRESH;
    } catch (cause) {
      if (!this.#token) throw Object.assign(new OIDCError('discovery'), { cause });
      this.#until = this.now() + SSO_RETRY;
    }
  }

  /**
   * Reads the provider's discovery document if there is none yet or it is older than SSO_REFRESH. begin calls
   * it, so an app needs it only to log at start whether the provider can be reached. A failed refresh keeps
   * the last good document. Without one it throws OIDCError("discovery"); its cause is safe to log.
   */
  async discover() {
    if (!this.enabled) throw new OIDCError('config');
    if (this.#token && this.now() < this.#until) return;
    this.#running ??= this.#readDiscovery().finally(() => {
      this.#running = null;
    });
    await this.#running;
  }

  /**
   * Starts a sign-in (no account) or a link round-trip for a signed-in account (S-OIDC-8 hand bind). Redirect
   * the browser to url and send the Set-Cookie value bindingCookie(binding, secure). Check the limiter first
   * (S-OIDC-10). Throws OIDCError; its kind is safe to log.
   * @param {string} [account]
   * @returns {Promise<import('./oidc.js').OIDCStart>}
   */
  async begin(account = '') {
    await this.discover();
    return account === '' ? this.#oidc.start() : this.#oidc.startLink(account);
  }

  /**
   * The Set-Cookie value of the binding cookie (S-OIDC-3). binding "" deletes it: do that in every answer of
   * the callback route. secure is Proxies.isHttps(info) (S-SESS-2).
   * @param {string} binding
   * @param {boolean} secure
   */
  bindingCookie(binding, secure) {
    return sessionCookie(this.cookie, binding, secure, binding ? OIDC_STATE_TTL : 0);
  }

  /**
   * The binding cookie's value from a Cookie header, or "". An app with a cookie parser does not need it.
   * @param {string | null | undefined} cookieHeader
   */
  bindingFrom(cookieHeader) {
    for (const c of String(cookieHeader ?? '').split(';')) {
      const i = c.indexOf('=');
      if (i > 0 && c.slice(0, i).trim() === this.cookie) return c.slice(i + 1).trim();
    }
    return '';
  }

  /**
   * Checks the callback, trades the code at the token endpoint and checks the ID token (S-OIDC-4, S-OIDC-5).
   * link is the account a link round-trip was started for: bind claims.key only if the request's session is
   * that account, and make no session (S-OIDC-8). link "" is a sign-in. Throws OIDCError; kind "token" means
   * the token endpoint could not be reached, refused the code or gave an unusable answer.
   * @param {URLSearchParams | Record<string, unknown>} query the callback's query
   * @param {string} binding the binding cookie's value, "" if missing
   * @returns {Promise<{ claims: import('./oidc.js').IDClaims, link: string }>}
   */
  async finish(query, binding) {
    const cb = this.#oidc.callback(query, binding);
    const form = this.#oidc.tokenForm(cb);
    if (this.#secret) form.set('client_secret', this.#secret); // client_secret_post
    let answer;
    try {
      answer = await this.#request(this.#token, { method: 'POST', body: form });
    } catch (cause) {
      throw Object.assign(new OIDCError('token'), { cause });
    }
    return { claims: this.#oidc.checkIDToken(idTokenFrom(answer), cb), link: cb.link };
  }
}
