// Pending second steps between a correct password and a right code (S-2FA-5). Port of go/signin/step.go.

import { hashToken, newToken } from './session.js';

/** Second-step settings (S-2FA-5). TTL in seconds. */
export const SECOND_STEP_TTL = 5 * 60;
export const MAX_SECOND_STEP_TRIES = 5;

/** The pending second step is unknown, used, expired or ended after too many wrong codes. Ask for the password again. */
export class StepEndedError extends Error {
  constructor() {
    super('aon-signin: the second step ended; sign in again');
    this.name = 'StepEndedError';
  }
}

/** Another check with the same token is running. Not a wrong try. */
export class StepBusyError extends Error {
  constructor() {
    super('aon-signin: the second step is being checked');
    this.name = 'StepBusyError';
  }
}

/** Too many pending sign-ins; try again later. */
export class PendingFullError extends Error {
  constructor() {
    super('aon-signin: too many sign-ins are waiting');
    this.name = 'PendingFullError';
  }
}

/**
 * Pending second steps (S-2FA-5). For S-2FA-6 (enrolment required) use a second SecondStep, so its tokens
 * cannot pass the code step.
 */
export class SecondStep {
  /** @type {Map<string, { user: string, expires: number, tries: number, busy: boolean }>} */
  #m = new Map();

  /**
   * @param {{ ttl?: number, maxTries?: number, max?: number, now?: () => number }} [opts] ttl in seconds;
   *   now returns Unix time in seconds
   */
  constructor({ ttl = SECOND_STEP_TTL, maxTries = MAX_SECOND_STEP_TRIES, max = 10000, now } = {}) {
    this.ttl = ttl;
    this.maxTries = maxTries;
    this.max = max;
    this.now = now ?? (() => Date.now() / 1000);
  }

  /**
   * Starts a pending second step for user and returns its token. Send the token in an HttpOnly cookie
   * (sessionCookie with SECOND_STEP_TTL) or a hidden form field, never in the address.
   * @param {string} user
   */
  begin(user) {
    const now = this.now();
    if (this.#m.size >= this.max) {
      for (const [k, e] of this.#m) if (now >= e.expires && !e.busy) this.#m.delete(k);
      if (this.#m.size >= this.max) throw new PendingFullError();
    }
    const tok = newToken();
    this.#m.set(hashToken(tok), { user, expires: now + this.ttl, tries: 0, busy: false });
    return tok;
  }

  /** @param {string} token */
  #live(token) {
    const k = hashToken(String(token ?? ''));
    const e = this.#m.get(k);
    if (e && this.now() >= e.expires) {
      this.#m.delete(k);
      return { k, e: undefined };
    }
    return { k, e };
  }

  /**
   * The user of a live pending step, without using it (for an enrolment page); null if none.
   * @param {string} token
   */
  peek(token) {
    return this.#live(token).e?.user ?? null;
  }

  /**
   * Runs check(user) for the pending step of token. check verifies the code (totpVerify or useBackupCode)
   * and saves the new last step or the remaining backup codes.
   * Resolves { user, ok: true } for a right code (the step is used up: make the session), or
   * { user, ok: false } for a wrong code (count it in the limiter; after maxTries the step ends).
   * Rejects with StepEndedError (ask for the password again) or StepBusyError (not a wrong try). An error
   * from check is passed on; it is not a wrong try and the step stays.
   * @param {string} token
   * @param {(user: string) => boolean | Promise<boolean>} check
   * @returns {Promise<{ user: string, ok: boolean }>}
   */
  async check(token, check) {
    const { k, e } = this.#live(token);
    if (!e) throw new StepEndedError();
    if (e.busy) throw new StepBusyError();
    e.busy = true;
    let ok;
    try {
      ok = Boolean(await check(e.user));
    } finally {
      e.busy = false;
    }
    if (ok) {
      this.#m.delete(k);
      return { user: e.user, ok: true };
    }
    e.tries++;
    if (e.tries >= this.maxTries) this.#m.delete(k);
    return { user: e.user, ok: false };
  }

  /**
   * Removes a pending step (for example on "cancel").
   * @param {string} token
   */
  end(token) {
    this.#m.delete(hashToken(String(token ?? '')));
  }
}
