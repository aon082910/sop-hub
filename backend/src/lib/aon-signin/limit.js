// Failed sign-in counter (S-RATE-1, S-RATE-2, S-RATE-4). Port of go/signin/limit.go.

/**
 * Builds the key from the client address (Proxies.client) and the username (case-insensitive). The
 * address cap (S-RATE-4) reads the address from it, so build every key with limitKey.
 * @param {string} client
 * @param {string} username
 */
export function limitKey(client, username) {
  return `${client}|${String(username).toLowerCase()}`;
}

/**
 * The client address part of a limitKey, or null for a key without one.
 * @param {string} key
 */
function clientOf(key) {
  const i = key.indexOf('|');
  return i < 0 ? null : key.slice(0, i);
}

/**
 * Counts failed sign-in and setup tries per key. 10 failures in 15 minutes block the key (S-RATE-1), 50 over
 * all names block the client address (S-RATE-4).
 */
export class Limiter {
  /** @typedef {{ n: number, first: number }} Hit */
  /** @type {Map<string, Hit>} */
  #hits = new Map();
  /** @type {Map<string, Map<string, Hit>>} client address: its keys in #hits */
  #clients = new Map();

  /**
   * @param {object} [opts]
   * @param {number} [opts.max] failures allowed in the window (default 10)
   * @param {number} [opts.windowMs] window length in milliseconds (default 15 minutes)
   * @param {() => number} [opts.now] clock in milliseconds (default Date.now), for tests
   * @param {number} [opts.maxPerClient] failures allowed per client address over all names (default 50;
   *   negative: no cap; never below max)
   */
  constructor({ max = 10, windowMs = 15 * 60 * 1000, now = Date.now, maxPerClient = 50 } = {}) {
    this.max = max > 0 ? max : 10;
    this.windowMs = windowMs > 0 ? windowMs : 15 * 60 * 1000;
    this.now = now;
    this.maxPerClient = maxPerClient < 0 ? maxPerClient : Math.max(maxPerClient || 50, this.max);
  }

  /** @param {string} key */
  #drop(key) {
    this.#hits.delete(key);
    const client = clientOf(key);
    const keys = client === null ? undefined : this.#clients.get(client);
    if (!keys) return;
    keys.delete(key);
    if (keys.size === 0) this.#clients.delete(/** @type {string} */ (client));
  }

  /**
   * Reports whether key has used up its tries in the current window (S-RATE-1), or its client address has
   * used up the tries of all names together (S-RATE-4).
   * @param {string} key
   */
  blocked(key) {
    const now = this.now();
    const h = this.#hits.get(key);
    if (h) {
      if (now - h.first > this.windowMs) this.#drop(key);
      else if (h.n >= this.max) return true;
    }
    const client = clientOf(key);
    if (client === null || this.maxPerClient < 0) return false;
    let total = 0;
    for (const [k, v] of this.#clients.get(client) ?? []) {
      if (now - v.first > this.windowMs) {
        this.#drop(k);
        continue;
      }
      total += v.n;
      if (total >= this.maxPerClient) return true;
    }
    return false;
  }

  /**
   * Records one failed try.
   * @param {string} key
   */
  fail(key) {
    const now = this.now();
    const h = this.#hits.get(key);
    if (h && now - h.first <= this.windowMs) {
      h.n++;
    } else {
      const hit = { n: 1, first: now };
      this.#hits.set(key, hit);
      const client = clientOf(key);
      if (client !== null) {
        const keys = this.#clients.get(client) ?? new Map();
        this.#clients.set(client, keys.set(key, hit));
      }
    }
    if (this.#hits.size > 10000) {
      for (const [k, v] of this.#hits) {
        if (now - v.first > this.windowMs) this.#drop(k);
      }
    }
  }

  /**
   * Clears the counter for key after a success (S-RATE-2). The failures of other names from the same address
   * stay (S-RATE-4).
   * @param {string} key
   */
  success(key) {
    this.#drop(key);
  }
}
