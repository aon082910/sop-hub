// Failed sign-in counter (S-RATE-1, S-RATE-2). Port of go/signin/limit.go.

/**
 * Builds the key from the client address (Proxies.client) and the username (case-insensitive).
 * @param {string} client
 * @param {string} username
 */
export function limitKey(client, username) {
  return `${client}|${String(username).toLowerCase()}`;
}

/** Counts failed sign-in and setup tries per key. 10 failures in 15 minutes block the key. */
export class Limiter {
  /** @type {Map<string, { n: number, first: number }>} */
  #hits = new Map();

  /**
   * @param {object} [opts]
   * @param {number} [opts.max] failures allowed in the window (default 10)
   * @param {number} [opts.windowMs] window length in milliseconds (default 15 minutes)
   * @param {() => number} [opts.now] clock in milliseconds (default Date.now), for tests
   */
  constructor({ max = 10, windowMs = 15 * 60 * 1000, now = Date.now } = {}) {
    this.max = max > 0 ? max : 10;
    this.windowMs = windowMs > 0 ? windowMs : 15 * 60 * 1000;
    this.now = now;
  }

  /**
   * Reports whether key has used up its tries in the current window.
   * @param {string} key
   */
  blocked(key) {
    const h = this.#hits.get(key);
    if (!h) return false;
    if (this.now() - h.first > this.windowMs) {
      this.#hits.delete(key);
      return false;
    }
    return h.n >= this.max;
  }

  /**
   * Records one failed try.
   * @param {string} key
   */
  fail(key) {
    const now = this.now();
    const h = this.#hits.get(key);
    if (h && now - h.first <= this.windowMs) h.n++;
    else this.#hits.set(key, { n: 1, first: now });
    if (this.#hits.size > 10000) {
      for (const [k, v] of this.#hits) {
        if (now - v.first > this.windowMs) this.#hits.delete(k);
      }
    }
  }

  /**
   * Clears the counter for key after a success (S-RATE-2).
   * @param {string} key
   */
  success(key) {
    this.#hits.delete(key);
  }
}
