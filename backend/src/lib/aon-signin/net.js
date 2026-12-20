// Client address, trusted proxies, "local", HTTPS detection, proxy-header sign-in and Origin checks
// (S-NET-*, S-SESS-2, S-PROXY-1, S-CSRF-*). Port of go/signin/net.go and the CSRF part of session.go.
//
// Framework-neutral: every function takes plain strings plus a headers object. Node's IncomingMessage
// headers (lower-case keys, values string or string[]) and fetch-style Headers (with .get) both work.
// fromNode(req) builds the request object from a node:http / Express / Fastify raw request.

import { isIP } from 'node:net';

/**
 * Request facts the checks need.
 * @typedef {object} RequestInfo
 * @property {string} remoteAddr the connection's peer address (Node: req.socket.remoteAddress)
 * @property {HeadersLike} headers request headers
 * @property {string} [method] HTTP method, for example "POST"
 * @property {string} [host] the Host header (or HTTP/2 :authority)
 * @property {boolean} [tls] true when the connection itself is TLS
 */

/**
 * @typedef {Record<string, string | string[] | undefined> | { get(name: string): string | null }} HeadersLike
 */

/** Headers that only a trusted proxy may set (S-NET-2). Lower case, as Node gives them. */
export const FORWARDING_HEADERS = ['forwarded', 'x-forwarded-for', 'x-real-ip', 'cf-connecting-ip', 'true-client-ip'];

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * Reads one header as a string ("" when missing). Repeated headers are joined with ", ".
 * @param {HeadersLike | undefined | null} headers
 * @param {string} name
 * @returns {string}
 */
export function getHeader(headers, name) {
  if (!headers) return '';
  const lower = name.toLowerCase();
  /** @type {unknown} */
  let v;
  if (typeof headers.get === 'function') {
    v = headers.get(lower);
  } else {
    const h = /** @type {Record<string, string | string[] | undefined>} */ (headers);
    v = h[lower];
    if (v === undefined) {
      for (const k of Object.keys(h)) {
        if (k.toLowerCase() === lower) {
          v = h[k];
          break;
        }
      }
    }
  }
  if (Array.isArray(v)) return v.join(', ');
  return typeof v === 'string' ? v : '';
}

// ---- IP parsing --------------------------------------------------------------------------------

/**
 * @typedef {object} IP
 * @property {4 | 6} family
 * @property {Uint8Array} bytes 4 or 16 bytes
 * @property {string} zone IPv6 zone ("" when none)
 */

/**
 * Parses an IPv4 or IPv6 address. IPv4-mapped IPv6 becomes IPv4 (S-NET-5).
 * @param {string} s
 * @returns {IP | null}
 */
function parseIP(s) {
  if (typeof s !== 'string' || s === '') return null;
  let zone = '';
  const pct = s.indexOf('%');
  if (pct >= 0) {
    zone = s.slice(pct + 1);
    s = s.slice(0, pct);
    if (zone === '') return null;
  }
  const fam = isIP(s);
  if (fam === 4) {
    if (zone) return null;
    return { family: 4, bytes: Uint8Array.from(s.split('.').map(Number)), zone: '' };
  }
  if (fam !== 6) return null;
  const bytes = expand6(s);
  if (!bytes) return null;
  const mapped = bytes.slice(0, 10).every((x) => x === 0) && bytes[10] === 0xff && bytes[11] === 0xff;
  if (mapped && !zone) return { family: 4, bytes: bytes.slice(12), zone: '' };
  return { family: 6, bytes, zone };
}

/**
 * @param {string} s an address that isIP() accepted as IPv6, without zone
 * @returns {Uint8Array | null}
 */
function expand6(s) {
  /** @param {string} part */
  const groups = (part) => {
    if (part === '') return [];
    const out = [];
    for (const g of part.split(':')) {
      if (g.includes('.')) {
        const v4 = g.split('.').map(Number);
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        out.push(parseInt(g, 16));
      }
    }
    return out;
  };
  const halves = s.split('::');
  let all;
  if (halves.length === 2) {
    const head = groups(halves[0]);
    const tail = groups(halves[1]);
    all = [...head, ...Array(8 - head.length - tail.length).fill(0), ...tail];
  } else {
    all = groups(s);
  }
  if (all.length !== 8 || all.some((g) => !(g >= 0 && g <= 0xffff))) return null;
  const b = new Uint8Array(16);
  all.forEach((g, i) => {
    b[2 * i] = g >> 8;
    b[2 * i + 1] = g & 0xff;
  });
  return b;
}

/**
 * Canonical text form (RFC 5952 for IPv6), the same as Go's netip.Addr.String().
 * @param {IP} ip
 */
function ipString(ip) {
  if (ip.family === 4) return ip.bytes.join('.');
  const g = [];
  for (let i = 0; i < 16; i += 2) g.push((ip.bytes[i] << 8) | ip.bytes[i + 1]);
  // Longest run of two or more zero groups (left-most on a tie) becomes "::".
  let best = -1;
  let bestLen = 1;
  for (let i = 0; i < 8; ) {
    if (g[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen) {
      best = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = (/** @type {number[]} */ a) => a.map((x) => x.toString(16)).join(':');
  const text = best < 0 ? hex(g) : `${hex(g.slice(0, best))}::${hex(g.slice(best + bestLen))}`;
  return ip.zone ? `${text}%${ip.zone}` : text;
}

/**
 * @typedef {object} Prefix
 * @property {4 | 6} family
 * @property {Uint8Array} bytes
 * @property {number} bits
 */

/**
 * @param {Prefix} pf
 * @param {IP} ip
 */
function contains(pf, ip) {
  if (pf.family !== ip.family || ip.zone) return false;
  let bits = pf.bits;
  for (let i = 0; bits > 0; i++, bits -= 8) {
    const mask = bits >= 8 ? 0xff : (0xff << (8 - bits)) & 0xff;
    if ((pf.bytes[i] & mask) !== (ip.bytes[i] & mask)) return false;
  }
  return true;
}

/**
 * @param {string} s "a.b.c.d/n", "x::y/n" or a bare address
 * @returns {Prefix | null}
 */
function parsePrefix(s) {
  const slash = s.indexOf('/');
  const ip = parseIP(slash < 0 ? s : s.slice(0, slash));
  if (!ip || ip.zone) return null;
  const max = ip.family === 4 ? 32 : 128;
  let bits = max;
  if (slash >= 0) {
    const b = s.slice(slash + 1);
    if (!/^\d{1,3}$/.test(b)) return null;
    bits = Number(b);
    if (bits > max) return null;
  }
  return { family: ip.family, bytes: ip.bytes, bits };
}

// Loopback, private (RFC 1918, RFC 4193) and link-local ranges (S-NET-4), as Go's
// IsLoopback || IsPrivate || IsLinkLocalUnicast.
const LOCAL_RANGES = /** @type {Prefix[]} */ (
  ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '::1/128', 'fc00::/7', 'fe80::/10'].map(
    parsePrefix,
  )
);

/**
 * Reports whether ip is loopback, private or link-local.
 * @param {string} ip
 */
export function isPrivate(ip) {
  const a = parseIP(ip);
  if (!a) return false;
  const plain = { ...a, zone: '' }; // a zone does not change the range
  return LOCAL_RANGES.some((pf) => contains(pf, plain));
}

/**
 * Returns the connection's peer address from a remote address ("host", "host:port" or "[v6]:port").
 * Known addresses come back in canonical form, IPv4-mapped IPv6 as IPv4 (S-NET-5).
 * @param {string | undefined | null} remoteAddr
 */
export function peerIP(remoteAddr) {
  let h = typeof remoteAddr === 'string' ? remoteAddr : '';
  const bracket = /^\[([^\]]*)\](?::\d*)?$/.exec(h);
  if (bracket) h = bracket[1];
  else if (h.split(':').length === 2) h = h.slice(0, h.indexOf(':'));
  const a = parseIP(h);
  return a ? ipString(a) : h;
}

// ---- Proxies -----------------------------------------------------------------------------------

/** The TRUSTED_PROXIES list (S-NET-1). An empty list trusts nobody. */
export class Proxies {
  /** @type {Prefix[]} */
  #prefixes;

  /** @param {Prefix[]} [prefixes] */
  constructor(prefixes = []) {
    this.#prefixes = prefixes;
  }

  /**
   * Reads a comma list of IPs and CIDRs, for example "172.18.0.0/16, 10.0.0.2".
   * Entries that do not parse are returned in bad so the app can log them.
   * @param {string | undefined | null} list
   * @returns {{ proxies: Proxies, bad: string[] }}
   */
  static parse(list) {
    /** @type {Prefix[]} */
    const prefixes = [];
    /** @type {string[]} */
    const bad = [];
    for (let f of String(list ?? '').split(',')) {
      f = f.trim();
      if (f === '') continue;
      const pf = parsePrefix(f);
      if (pf) prefixes.push(pf);
      else bad.push(f);
    }
    return { proxies: new Proxies(prefixes), bad };
  }

  /**
   * Reports whether ip (text) is a trusted proxy.
   * @param {string} ip
   */
  trusted(ip) {
    const a = parseIP(ip);
    if (!a) return false;
    return this.#prefixes.some((pf) => contains(pf, a));
  }

  /**
   * Returns the client address and whether the request counts as local (S-NET-3, S-NET-4, S-NET-6).
   * @param {string | undefined | null} remoteAddr the connection's peer (Node: req.socket.remoteAddress)
   * @param {HeadersLike} headers
   * @returns {{ client: string, local: boolean }}
   */
  client(remoteAddr, headers) {
    const peer = peerIP(remoteAddr);
    if (!this.trusted(peer)) {
      // S-NET-2, S-NET-4: forwarded by something we do not trust (for example cloudflared on the
      // same host, which connects from 127.0.0.1): use the peer, and never call it local.
      for (const name of FORWARDING_HEADERS) {
        if (getHeader(headers, name) !== '') return { client: peer, local: false };
      }
      return { client: peer, local: isPrivate(peer) };
    }
    // S-NET-3: right-most X-Forwarded-For entry that is not itself a trusted proxy.
    let client = peer;
    let found = false; // the walk reached an entry that is not a trusted proxy: the real client
    const parts = getHeader(headers, 'x-forwarded-for').split(',');
    for (let i = parts.length - 1; i >= 0; i--) {
      const a = parseIP(parts[i].trim());
      if (!a) break; // broken header: stop at the last good hop
      client = ipString(a);
      if (!this.trusted(client)) {
        found = true;
        break;
      }
    }
    if (!found) {
      // S-NET-6 (1.0.2): a trusted proxy forwarded the request, but X-Forwarded-For is missing,
      // broken or names only trusted proxies, so the real client is unknown: never local.
      // A trusted peer with no forwarding header at all is the proxy's own request.
      for (const name of FORWARDING_HEADERS) {
        if (getHeader(headers, name) !== '') return { client, local: false };
      }
    }
    return { client, local: isPrivate(client) };
  }

  /**
   * client() for a request object.
   * @param {RequestInfo} req
   */
  clientOf(req) {
    return this.client(req.remoteAddr, req.headers);
  }

  /**
   * Reports whether the request came over HTTPS: TLS on the connection or X-Forwarded-Proto from a
   * trusted proxy (S-SESS-2). Use it for the cookie's Secure flag.
   * @param {RequestInfo} req
   */
  isHttps(req) {
    if (req.tls) return true;
    return this.trusted(peerIP(req.remoteAddr)) && getHeader(req.headers, 'x-forwarded-proto').trim().toLowerCase() === 'https';
  }

  /**
   * Returns the username from the proxy sign-in header (S-PROXY-1). It is "" unless header is set and
   * the peer is a trusted proxy. The app must still check that the user exists and is active, and must
   * never create users or grant admin from it (S-PROXY-2).
   * @param {RequestInfo} req
   * @param {string | undefined | null} header the AUTH_PROXY_HEADER setting, for example "Remote-User"
   */
  proxyUser(req, header) {
    if (!header || !this.trusted(peerIP(req.remoteAddr))) return '';
    return getHeader(req.headers, header).trim();
  }

  /**
   * Applies S-CSRF-1 only: the Origin host must match the request host, X-Forwarded-Host from a
   * trusted proxy, or an allowed origin. Safe methods and a missing Origin pass; "null" fails.
   * Meaning unchanged since 1.0.0; checkWrite is the full check (S-CSRF-4, 1, 2).
   * @param {RequestInfo} req
   * @param {string[]} [allowed] extra full origins (CORS_ORIGINS), for example "https://phone.example"
   */
  checkOrigin(req, allowed = []) {
    if (SAFE_METHODS.has(String(req.method ?? 'GET').toUpperCase())) return true;
    const o = getHeader(req.headers, 'origin');
    if (o === '') return true;
    if (o === 'null') return false;
    if (originAllowed(o, allowed)) return true;
    const host = originHost(o);
    if (host === '') return false;
    if (host.toLowerCase() === String(req.host ?? '').toLowerCase()) return true;
    if (this.trusted(peerIP(req.remoteAddr))) {
      const fh = getHeader(req.headers, 'x-forwarded-host').split(',')[0].trim();
      return fh !== '' && host.toLowerCase() === fh.toLowerCase();
    }
    return false;
  }

  /**
   * Applies S-CSRF-4, S-CSRF-1 and S-CSRF-2 to a cookie-authenticated request. Safe methods pass.
   * - Sec-Fetch-Site other than same-origin or none fails, unless Origin is allowed (S-CSRF-4).
   * - A present Origin must pass checkOrigin (S-CSRF-1); a match is enough, so HTML forms work.
   * - Origin "null" passes only with Sec-Fetch-Site same-origin or none (S-CSRF-6).
   * - With neither header, the request must send JSON or X-AoN-Request: 1 (S-CSRF-2), or one of the app's
   *   scriptHeaders (S-CSRF-7, for example ['X-Mail-Hub']) with a non-empty value. Names a page can send
   *   without a CORS preflight (Accept, Accept-Language, Content-Language, Content-Type, Range) are ignored.
   * Requests authenticated by a bearer token (no cookie) skip this check (S-CSRF-3).
   * @param {RequestInfo} req
   * @param {string[]} [allowed]
   * @param {{ scriptHeaders?: string[] }} [options]
   */
  checkWrite(req, allowed = [], { scriptHeaders = [] } = {}) {
    if (SAFE_METHODS.has(String(req.method ?? 'GET').toUpperCase())) return true;
    const origin = getHeader(req.headers, 'origin');
    const site = getHeader(req.headers, 'sec-fetch-site');
    if (site !== '' && site !== 'same-origin' && site !== 'none') {
      return origin !== '' && originAllowed(origin, allowed);
    }
    // S-CSRF-6: Referrer-Policy no-referrer makes same-origin forms send Origin: null.
    if (origin === 'null' && site !== '') return true;
    if (origin !== '') return this.checkOrigin(req, allowed);
    if (site !== '') return true;
    const ct = getHeader(req.headers, 'content-type').toLowerCase();
    if (ct.startsWith('application/json') || getHeader(req.headers, 'x-aon-request') === '1') return true;
    return scriptHeaders.some(
      (name) => !CORS_SAFELISTED.has(String(name).trim().toLowerCase()) && getHeader(req.headers, name).trim() !== '',
    );
  }
}

/** Headers a page may send without a CORS preflight (S-CSRF-7). */
const CORS_SAFELISTED = new Set(['', 'accept', 'accept-language', 'content-language', 'content-type', 'range']);

/** Headers whose presence means a proxy may have forwarded the request (S-NET-7). Lower case. */
export const MACHINE_HEADERS = [...FORWARDING_HEADERS, 'x-forwarded-host', 'x-forwarded-proto', 'via'];

/**
 * Whether a header is present at all (even empty).
 * @param {HeadersLike | undefined | null} headers
 * @param {string} name
 */
function hasHeader(headers, name) {
  if (!headers) return false;
  if (typeof headers.get === 'function') return /** @type {any} */ (headers).has?.(name) ?? headers.get(name) !== null;
  const lower = name.toLowerCase();
  return Object.keys(headers).some((k) => k.toLowerCase() === lower && /** @type {any} */ (headers)[k] !== undefined);
}

/**
 * Whether the request comes from this machine (S-NET-7): a loopback peer and none of MACHINE_HEADERS,
 * whatever TRUSTED_PROXIES says. Use it, never local, for "this machine may skip sign-in".
 * @param {string} remoteAddr
 * @param {HeadersLike} headers
 */
export function isMachine(remoteAddr, headers) {
  const a = parseIP(peerIP(remoteAddr));
  if (!a || !contains(LOOPBACK_V4, { ...a, zone: '' }) && !contains(LOOPBACK_V6, { ...a, zone: '' })) return false;
  return !MACHINE_HEADERS.some((n) => hasHeader(headers, n));
}

/**
 * isMachine for a RequestInfo (fromNode(req)).
 * @param {RequestInfo} req
 */
export function machineOf(req) {
  return isMachine(req.remoteAddr, req.headers);
}

const LOOPBACK_V4 = /** @type {Prefix} */ (parsePrefix('127.0.0.0/8'));
const LOOPBACK_V6 = /** @type {Prefix} */ (parsePrefix('::1/128'));

/**
 * Whether origin is one of the allowed full origins (CORS_ORIGINS), ignoring case and trailing slashes.
 * @param {string} origin
 * @param {string[]} allowed
 */
function originAllowed(origin, allowed) {
  const trimSlash = (/** @type {string} */ s) => s.replace(/\/+$/, '').toLowerCase();
  const o = trimSlash(origin);
  return allowed.some((a) => trimSlash(a) === o);
}

/**
 * Host (with port, as written) of an Origin value, like Go's url.Parse(o).Host. "" when there is none.
 * Unlike WHATWG URL it keeps a default port such as ":443", the same as the Go module.
 * @param {string} o
 */
function originHost(o) {
  const m = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#]*)/.exec(o);
  if (!m) return '';
  const authority = m[1];
  return authority.slice(authority.lastIndexOf('@') + 1);
}

/**
 * Builds a RequestInfo from a node:http IncomingMessage (also Express req, Fastify request.raw).
 * Reads the socket's peer address, never req.ip, so framework "trust proxy" settings do not matter.
 * @param {import('node:http').IncomingMessage} req
 * @returns {RequestInfo}
 */
export function fromNode(req) {
  const h = req.headers;
  const authority = h[':authority'];
  return {
    method: req.method ?? 'GET',
    host: h.host ?? (typeof authority === 'string' ? authority : ''),
    remoteAddr: req.socket?.remoteAddress ?? '',
    headers: h,
    tls: Boolean(/** @type {import('node:tls').TLSSocket} */ (req.socket)?.encrypted),
  };
}
