// One-time first-login setup code (S-SETUP-2..9). Port of go/signin/setup.go.

import { randomBytes, timingSafeEqual } from 'node:crypto';

/** Crockford base32 alphabet: no I, L, O, U. */
export const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/** How many wrong codes are allowed before a new code is made (S-SETUP-5). */
export const MAX_SETUP_TRIES = 5;

/**
 * Formats a normalized code as XXXX-XXXX-XXXX-XXXX.
 * @param {string} c
 */
export function displayCode(c) {
  if (c.length !== 16) return c;
  return `${c.slice(0, 4)}-${c.slice(4, 8)}-${c.slice(8, 12)}-${c.slice(12, 16)}`;
}

/**
 * Applies S-SETUP-4: upper case, drop spaces, tabs and dashes, O->0, I/L->1.
 * @param {string} input
 */
export function normalizeCode(input) {
  return String(input)
    .toUpperCase()
    .replace(/[ \t-]/g, '')
    .replaceAll('O', '0')
    .replace(/[IL]/g, '1');
}

/**
 * Thrown by SetupCode.use while another claim with the correct code is running (S-SETUP-9).
 * It is not a wrong try: do not count it in the rate limiter.
 */
export class SetupBusyError extends Error {
  constructor() {
    super('another first-login claim is running');
    this.name = 'SetupBusyError';
    this.code = 'SETUP_BUSY';
  }
}

/**
 * Holds the one-time first-login code (S-SETUP-2..9).
 * The code is never returned by any method: it only goes to the announce callback,
 * which must write it to the log or console, never to a web page (S-SETUP-3, S-SETUP-8).
 * Tests capture the code in the callback.
 */
export class SetupCode {
  /** @type {string} normalized, 16 chars; "" when used up or not made yet */
  #code = '';
  #tries = 0;
  /** a use() call with the correct code is waiting for its fn */
  #reserved = false;
  /** @type {((display: string) => void) | undefined} */
  #announce;

  /**
   * Makes a code and announces it, unless start is false (then call ensure()).
   * @param {(display: string) => void} [announce] called with XXXX-XXXX-XXXX-XXXX whenever a new code is made
   * @param {{ start?: boolean }} [options]
   */
  constructor(announce, { start = true } = {}) {
    this.#announce = announce;
    if (start) this.ensure();
  }

  #renew() {
    const b = randomBytes(16);
    let code = '';
    for (const x of b) code += CROCKFORD[x & 31]; // 5 bits each, 80 bits total
    this.#code = code;
    this.#tries = 0;
    this.#reserved = false;
    if (this.#announce) this.#announce(displayCode(code));
  }

  /**
   * Makes and announces a new code if none is waiting (S-SETUP-7). Call it at start and on each
   * request while the first account has no password, so a reset-password run by another process
   * gets a new code in this server's log.
   */
  ensure() {
    if (this.#code === '') this.#renew();
  }

  /**
   * Tests input; a wrong code counts as a try and the fifth makes a new code (S-SETUP-5).
   * @param {string} input
   */
  #match(input) {
    const got = Buffer.from(normalizeCode(input), 'utf8');
    const want = Buffer.from(this.#code, 'utf8');
    if (got.length === want.length && timingSafeEqual(got, want)) return true;
    this.#tries++;
    if (this.#tries >= MAX_SETUP_TRIES) this.#renew();
    return false;
  }

  /**
   * Claims the first account with the code (S-SETUP-9). For the right code it awaits fn, which must
   * check the new password (checkPolicy, the repeat field), hash it and save it. The code is used up
   * only if fn resolves; if fn throws, the code stays valid, the try is not counted, and the error
   * is rethrown.
   *
   * Resolves true when claimed, false for a wrong code or no code waiting (count it in the limiter).
   * Rejects with SetupBusyError while another claim is waiting for its fn. The code is checked before
   * the first await, so two requests cannot both pass.
   * @param {string} input
   * @param {() => unknown | Promise<unknown>} [fn]
   * @returns {Promise<boolean>}
   */
  async use(input, fn) {
    if (this.#code === '') return false;
    if (this.#reserved) throw new SetupBusyError();
    if (!this.#match(input)) return false;
    this.#reserved = true;
    try {
      if (fn) await fn();
    } catch (err) {
      this.#reserved = false;
      throw err;
    }
    this.#reserved = false;
    this.#code = '';
    return true;
  }

  /**
   * Tests input and uses up a correct code at once. After MAX_SETUP_TRIES wrong tries a new code
   * is made and announced. Prefer use(), which keeps the code if saving the password fails (S-SETUP-9).
   * @param {string} input
   * @returns {boolean}
   */
  check(input) {
    if (this.#code === '' || this.#reserved) return false;
    if (!this.#match(input)) return false;
    this.#code = '';
    return true;
  }

  /** Reports whether a code is waiting to be used. */
  get active() {
    return this.#code !== '';
  }
}
