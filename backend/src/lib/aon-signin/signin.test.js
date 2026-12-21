// Tests for the Node module: the shared conformance cases plus unit tests that mirror
// go/signin/signin_test.go. Run: node --test (in this folder), or in an app:
// node --test server/lib/aon-signin/signin.test.js

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { _useArgon2Backend, BACKEND_BUILTIN, BACKEND_NODE_RS } from './hash.js';
import {
  hashPassword,
  verify,
  verifyDummy,
  checkPolicy,
  argon2Backend,
  SetupCode,
  SetupBusyError,
  normalizeCode,
  CROCKFORD,
  MAX_SETUP_TRIES,
  Proxies,
  peerIP,
  fromNode,
  newToken,
  hashToken,
  sessionCookie,
  Limiter,
  limitKey,
  newTOTPSecret,
  totpCode,
  totpStep,
  totpVerify,
  totpURI,
  newBackupCodes,
  hashBackupCode,
  useBackupCode,
  SecondStep,
  StepEndedError,
  StepBusyError,
  PendingFullError,
  OIDC,
  OIDCError,
  checkIDToken,
  idTokenFrom,
  ssoNeedsSecondStep,
  checkEndpoint,
  checkDiscovery,
  subjectKey,
  pkceChallenge,
  isMachine,
} from './index.js';
import { _hotp } from './totp.js';

const here = dirname(fileURLToPath(import.meta.url));

// In this repo the cases live in ../conformance/. In an app's vendored copy, put cases.json in testdata/.
function load() {
  const vendored = join(here, 'testdata', 'cases.json');
  const file = existsSync(vendored) ? vendored : join(here, '..', 'conformance', 'cases.json');
  const c = JSON.parse(readFileSync(file, 'utf8'));
  // A missing section must fail, never pass with zero cases.
  for (const section of ['hash_verify', 'password_policy', 'setup_code_normalize', 'client', 'origin', 'write', 'setup',
    // 2.0
    'totp_rfc6238', 'totp_verify', 'totp_uri', 'backup_code', 'second_step', 'pkce', 'oidc_flow', 'id_token',
    'oidc_endpoint', 'oidc_discovery', 'subject_key', 'hash_verify_bounded', 'machine',
    // 2.0.1
    'id_token_from', 'sso_second_step', 'oidc_link',
    // 2.1 (sso.test.js checks the sections of the optional files)
    'limiter']) {
    if (!Array.isArray(c[section]) || c[section].length === 0) throw new Error(`cases.json is missing ${section}`);
  }
  return c;
}
const cases = load();

/** @param {Record<string, string>} h */
const lower = (h) => Object.fromEntries(Object.entries(h ?? {}).map(([k, v]) => [k.toLowerCase(), v]));

test('conformance: hash_verify', async () => {
  for (const [i, c] of cases.hash_verify.entries()) {
    const { ok, needsRehash } = await verify(c.password, c.hash);
    assert.equal(ok, c.ok, `case ${i} (${c.rule}, ${c.hash.slice(0, 20)}): ok`);
    if (c.needs_rehash !== undefined && ok) {
      assert.equal(needsRehash, c.needs_rehash, `case ${i} (${c.rule}, ${c.hash.slice(0, 20)}): needsRehash`);
    }
  }
});

test('conformance: password_policy', () => {
  for (const [i, c] of cases.password_policy.entries()) {
    const pw = c.password_repeat ? c.password_repeat[0].repeat(c.password_repeat[1]) : c.password;
    assert.equal(checkPolicy(pw) === null, c.ok, `case ${i} (${Buffer.byteLength(pw)} bytes)`);
  }
});

test('conformance: setup_code_normalize', () => {
  for (const c of cases.setup_code_normalize) {
    assert.equal(normalizeCode(c.in), c.out, `normalizeCode(${JSON.stringify(c.in)})`);
  }
});

test('conformance: client', () => {
  for (const c of cases.client) {
    const { proxies, bad } = Proxies.parse(c.trusted.join(','));
    assert.deepEqual(bad, [], `${c.name}: bad proxies`);
    // Node gives req.socket.remoteAddress (no port) and lower-case header keys.
    const got = proxies.client(c.peer, lower(c.headers));
    assert.deepEqual(got, { client: c.client, local: c.local }, c.name);
    // Same answer when the address carries a port, as in Go's RemoteAddr.
    if (c.peer !== 'not-an-ip') {
      const withPort = c.peer.includes(':') ? `[${c.peer}]:12345` : `${c.peer}:12345`;
      assert.deepEqual(proxies.client(withPort, lower(c.headers)), { client: c.client, local: c.local }, `${c.name} (with port)`);
    }
  }
});

test('conformance: origin', () => {
  for (const [i, c] of cases.origin.entries()) {
    let proxies = new Proxies();
    let remoteAddr = '203.0.113.50';
    if (c.peer_trusted) {
      remoteAddr = '172.18.0.2';
      proxies = Proxies.parse('172.18.0.2').proxies;
    }
    /** @type {Record<string, string>} */
    const headers = { host: c.host };
    if (c.origin) headers.origin = c.origin;
    if (c.forwarded_host) headers['x-forwarded-host'] = c.forwarded_host;
    const got = proxies.checkOrigin({ method: c.method, host: c.host, remoteAddr, headers }, c.allowed);
    assert.equal(got, c.ok, `case ${i} (${c.method} ${c.host} from ${c.origin})`);
  }
});

test('conformance: write', () => {
  const names = { origin: 'origin', sec_fetch_site: 'sec-fetch-site', content_type: 'content-type', x_aon_request: 'x-aon-request', forwarded_host: 'x-forwarded-host' };
  for (const c of cases.write) {
    let proxies = new Proxies();
    let remoteAddr = '203.0.113.50';
    if (c.peer_trusted) {
      remoteAddr = '172.18.0.2';
      proxies = Proxies.parse('172.18.0.2').proxies;
    }
    /** @type {Record<string, string>} */
    const headers = { host: c.host };
    for (const [key, name] of Object.entries(names)) if (c[key]) headers[name] = c[key];
    for (const [k, v] of Object.entries(c.extra ?? {})) headers[k.toLowerCase()] = v;
    for (const h of [headers, new Headers(headers)]) {
      const got = proxies.checkWrite({ method: c.method, host: c.host, remoteAddr, headers: h }, c.allowed, { scriptHeaders: c.extra_headers ?? [] });
      assert.equal(got, c.ok, `${c.name} (${c.rule})`);
    }
  }
});

test('conformance: setup', async () => {
  for (const c of cases.setup) {
    /** @type {string[]} */
    const shown = [];
    const s = new SetupCode((d) => shown.push(d), { start: c.start });
    for (const [i, st] of c.steps.entries()) {
      let input = '0000-0000-0000-0000';
      if (['last', 'last_lower', 'first'].includes(st.code)) {
        assert.ok(shown.length > 0, `${c.name} step ${i}: no code announced`);
        input = st.code === 'first' ? shown[0] : shown.at(-1);
        if (st.code === 'last_lower') input = input.toLowerCase();
      }
      let got = '';
      if (st.op === 'ensure') s.ensure();
      else if (st.op === 'check') got = s.check(input) ? 'ok' : 'wrong';
      else if (st.op === 'use') {
        const failure = new Error('fn failed');
        try {
          got = (await s.use(input, async () => {
            if (st.fn === 'error') throw failure;
          })) ? 'ok' : 'wrong';
        } catch (err) {
          assert.equal(err, failure);
          got = 'error';
        }
      } else assert.fail(`unknown op ${st.op}`);
      const where = `${c.name} step ${i} (${st.op} ${st.code ?? ''})`;
      if ('want' in st) assert.equal(got, st.want, where);
      if ('active' in st) assert.equal(s.active, st.active, where);
      if ('announced' in st) assert.equal(shown.length, st.announced, where);
    }
  }
});

test('setup use: busy while fn awaits, code kept after fn error', async () => {
  /** @type {string[]} */
  const shown = [];
  const s = new SetupCode((d) => shown.push(d));
  const code = shown[0];
  /** @type {() => void} */
  let release = () => {};
  const gate = new Promise((r) => { release = () => r(undefined); });
  const first = s.use(code, async () => {
    await gate;
    throw new Error('save failed');
  });
  assert.equal(s.active, true, 'reserved code reported as not active');
  await assert.rejects(s.use(code, async () => {}), SetupBusyError);
  assert.equal(s.check(code), false, 'check accepted a reserved code');
  release();
  await assert.rejects(first, /save failed/);
  // Many requests at once: exactly one claims.
  const results = await Promise.allSettled(Array.from({ length: 20 }, () => s.use(code, async () => { await new Promise((r) => setTimeout(r, 5)); })));
  assert.equal(results.filter((r) => r.status === 'fulfilled' && r.value === true).length, 1, 'one code claimed twice');
  assert.equal(s.active, false);
  assert.equal(shown.length, 1, 'busy or failed claims counted as wrong tries');
});

test('hash round trip', async () => {
  const h = await hashPassword('a long enough password');
  assert.match(h, /^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
  assert.deepEqual(await verify('a long enough password', h), { ok: true, needsRehash: false });
  assert.equal((await verify('a long enough passwore', h)).ok, false);
  assert.notEqual(await hashPassword('a long enough password'), h, 'salt not random');
  await verifyDummy('x'); // must not throw
});

test('hash: weak argon2id params need rehash, $2y$ works, broken hashes fail', async () => {
  const pw = 'correct horse battery staple';
  const strong = await hashPassword(pw);
  const tampered = strong.replace('m=19456,t=2', 'm=19456,t=1');
  // Different t gives a different key, so this must fail, not need a rehash.
  assert.deepEqual(await verify(pw, tampered), { ok: false, needsRehash: false });
  // Made with argon2-cffi (Python), so the test needs no argon2 package of its own.
  const weak = '$argon2id$v=19$m=8192,t=2,p=1$YRw1fJlNBeykcVEaUkMbiA$BhgdwW0KL0JeSpBfmSvRdgV5JxdWP0eKhoUDKThVAgQ';
  assert.deepEqual(await verify(pw, weak), { ok: true, needsRehash: true }, 'weak argon2id params (S-PASS-3)');
  const bc = cases.hash_verify.find((c) => c.hash.startsWith('$2b$') && c.ok).hash;
  assert.deepEqual(await verify(pw, bc.replace('$2b$', '$2y$')), { ok: true, needsRehash: true });
  assert.deepEqual(await verify(pw, bc.replace('$2b$', '$2a$')), { ok: true, needsRehash: true });
  for (const broken of ['$argon2id$v=19$m=19456,t=2,p=1$!!!$abc', '$argon2id$v=16$m=1,t=1,p=1$YQ$YQ', '$scrypt$ln=99,r=8,p=1$YQ$YQ', '$pbkdf2-sha1$1$YQ$YQ']) {
    assert.equal((await verify(pw, broken)).ok, false, broken); // needsRehash only counts when ok
  }
  assert.equal((await verify('x'.repeat(1025), strong)).ok, false, 'over-long password');
});

// Node 24.7+ has argon2 in node:crypto; older Node uses @node-rs/argon2. Run the hash vectors through every
// backend this Node can load, so an app may use either (1.0.2).
test('argon2 backends: both give the same results', async () => {
  const backends = [];
  if (typeof (/** @type {any} */ (await import('node:crypto'))).argon2 === 'function') backends.push(BACKEND_BUILTIN);
  try {
    await import('@node-rs/argon2');
    backends.push(BACKEND_NODE_RS);
  } catch {
    // not installed: fine on Node 24.7+ only
  }
  assert.ok(backends.length > 0, 'no argon2 backend: Node before 24.7 needs @node-rs/argon2');
  assert.ok(backends.includes(argon2Backend()), `default backend ${argon2Backend()} not loadable`);
  const before = argon2Backend();
  try {
    for (const b of backends) {
      _useArgon2Backend(b);
      for (const [i, c] of cases.hash_verify.entries()) {
        if (!c.hash.startsWith('$argon2id$')) continue;
        const got = await verify(c.password, c.hash);
        assert.equal(got.ok, c.ok, `${b} case ${i}`);
        if (c.ok) assert.equal(got.needsRehash, c.needs_rehash, `${b} case ${i} needsRehash`);
      }
      const h = await hashPassword('a long enough password');
      for (const other of backends) {
        _useArgon2Backend(other);
        assert.deepEqual(await verify('a long enough password', h), { ok: true, needsRehash: false }, `${b} hash, ${other} verify`);
      }
      _useArgon2Backend(b);
    }
  } finally {
    _useArgon2Backend(before);
  }
});

test('policy counts characters for the minimum and bytes for the maximum', () => {
  assert.equal(checkPolicy('ééééééééééé')?.code, 'PASSWORD_SHORT'); // 11 chars, 22 bytes
  assert.equal(checkPolicy('éééééééééééé'), null); // 12 chars
  assert.equal(checkPolicy('é'.repeat(129))?.code, 'PASSWORD_LONG'); // 258 bytes
});

test('setup code', () => {
  /** @type {string[]} */
  const shown = [];
  const s = new SetupCode((d) => shown.push(d));
  assert.equal(shown.length, 1);
  assert.match(shown[0], /^[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$/);
  for (const ch of shown[0].replaceAll('-', '')) assert.ok(CROCKFORD.includes(ch), `bad char ${ch}`);
  for (let i = 0; i < MAX_SETUP_TRIES - 1; i++) assert.equal(s.check('0000-0000-0000-000X'), false);
  assert.equal(shown.length, 1, 'renewed too early');
  assert.equal(s.check(shown[0].toLowerCase()), true, 'right code (lower case) refused');
  assert.equal(s.active, false);
  assert.equal(s.check(shown[0]), false, 'code reused');

  const s2 = new SetupCode((d) => shown.push(d));
  const first = shown.at(-1);
  for (let i = 0; i < MAX_SETUP_TRIES; i++) s2.check('nope');
  assert.ok(shown.length >= 3 && shown.at(-1) !== first, 'code not renewed after max tries');
  assert.equal(s2.check(first), false, 'old code still works after renewal');
  assert.equal(s2.check(shown.at(-1)), true);
  assert.equal(JSON.stringify(s2), '{}', 'code must not leak through JSON');
});

test('tokens and cookie', () => {
  const a = newToken();
  const b = newToken('hh_');
  assert.equal(a.length, 43);
  assert.match(a, /^[A-Za-z0-9_-]{43}$/);
  assert.ok(b.startsWith('hh_') && b.slice(3) !== a);
  assert.equal(hashToken(a).length, 64);
  assert.notEqual(hashToken(a), a);
  assert.equal(hashToken('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(sessionCookie('s', a, true, 3600), `s=${a}; Path=/; Max-Age=3600; HttpOnly; SameSite=Lax; Secure`);
  assert.equal(sessionCookie('s', a, false, 0), 's=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax');
  assert.throws(() => sessionCookie('s', 'a;b', true, 60));
});

test('checkWrite: same-origin forms pass, scripts need JSON or X-AoN-Request', () => {
  const p = new Proxies();
  const form = { method: 'POST', host: 'app.local', remoteAddr: '192.168.1.5', headers: { 'content-type': 'application/x-www-form-urlencoded' } };
  assert.equal(p.checkWrite(form), false, 'form post without Origin or Sec-Fetch-Site accepted');
  assert.equal(p.checkWrite({ ...form, headers: { ...form.headers, origin: 'http://app.local' } }), true, 'same-origin form refused');
  assert.equal(p.checkWrite({ ...form, headers: { ...form.headers, origin: 'http://app.local', 'sec-fetch-site': 'cross-site' } }), false, 'cross-site form accepted');
  assert.equal(p.checkWrite({ ...form, headers: { ...form.headers, 'x-aon-request': '1' } }), true, 'header refused');
  assert.equal(p.checkWrite({ ...form, headers: { 'content-type': 'application/json; charset=utf-8' } }), true, 'json refused');
  assert.equal(p.checkWrite({ ...form, method: 'GET' }), true, 'GET refused');
  const evil = { ...form, headers: { 'content-type': 'application/json', origin: 'https://evil.example' } };
  assert.equal(p.checkWrite(evil), false, 'cross-site JSON accepted');
});

test('isHttps and proxyUser trust only trusted peers', () => {
  const { proxies: p } = Proxies.parse('10.0.0.2');
  const headers = { 'x-forwarded-proto': 'https', 'remote-user': 'aon0829' };
  const r = { remoteAddr: '10.0.0.9', headers };
  assert.equal(p.isHttps(r), false);
  assert.equal(p.proxyUser(r, 'Remote-User'), '', 'untrusted peer believed');
  const t = { remoteAddr: '10.0.0.2', headers };
  assert.equal(p.isHttps(t), true);
  assert.equal(p.proxyUser(t, 'Remote-User'), 'aon0829', 'trusted peer ignored');
  assert.equal(p.proxyUser(t, ''), '', 'proxy mode on without header setting');
  assert.equal(p.isHttps({ remoteAddr: '10.0.0.9', headers: {}, tls: true }), true);
});

test('proxies: parse, IPv6 CIDR, mapped addresses, header forms', () => {
  const { proxies, bad } = Proxies.parse(' 172.18.0.0/16, fd00:1::/32 ,, 10.0.0.2, ::ffff:10.0.0.9, nope, 1.2.3.4/33, 010.0.0.1');
  assert.deepEqual(bad, ['nope', '1.2.3.4/33', '010.0.0.1']);
  assert.equal(proxies.trusted('172.18.200.1'), true);
  assert.equal(proxies.trusted('172.19.0.1'), false);
  assert.equal(proxies.trusted('FD00:1:abcd::5'), true);
  assert.equal(proxies.trusted('fd00:2::5'), false);
  assert.equal(proxies.trusted('::ffff:172.18.0.3'), true);
  assert.equal(proxies.trusted('10.0.0.9'), true);
  assert.equal(proxies.trusted(''), false);
  assert.equal(new Proxies().trusted('127.0.0.1'), false, 'empty list trusts nobody');

  assert.equal(peerIP('::ffff:192.168.1.50'), '192.168.1.50');
  assert.equal(peerIP('[::1]:443'), '::1');
  assert.equal(peerIP('FD12:3456:0:0:0:0:0:1'), 'fd12:3456::1');
  assert.equal(peerIP('2001:db8:0:0:1:0:0:1'), '2001:db8::1:0:0:1');
  assert.equal(peerIP('1.2.3.4:80'), '1.2.3.4');
  assert.equal(peerIP(undefined), '');

  const { proxies: p } = Proxies.parse('172.18.0.2');
  // Mixed-case keys, array values and fetch-style Headers all work.
  assert.deepEqual(p.client('172.18.0.2', { 'X-Forwarded-For': '203.0.113.9' }), { client: '203.0.113.9', local: false });
  assert.deepEqual(p.client('172.18.0.2', { 'x-forwarded-for': ['192.168.1.5', '203.0.113.9'] }), { client: '203.0.113.9', local: false });
  assert.deepEqual(p.client('127.0.0.1', new Headers({ 'CF-Connecting-IP': '203.0.113.9' })), { client: '127.0.0.1', local: false });
  assert.deepEqual(p.client('172.18.0.2', { 'x-forwarded-for': 'junk, 203.0.113.9' }), { client: '203.0.113.9', local: false });
  assert.deepEqual(p.client('172.18.0.2', { 'x-forwarded-for': '203.0.113.9, junk' }), { client: '172.18.0.2', local: false }, 'client unknown: not local (1.0.2)');
  assert.deepEqual(p.client('127.0.0.1', { 'x-real-ip': '' }), { client: '127.0.0.1', local: true }, 'empty header ignored');
  assert.deepEqual(p.client('169.254.1.1', {}), { client: '169.254.1.1', local: true });
  assert.deepEqual(p.client('fe80::1%eth0', {}), { client: 'fe80::1%eth0', local: true });
  assert.deepEqual(p.client('100.64.0.1', {}), { client: '100.64.0.1', local: false }, 'CGNAT/Tailscale is not private');
});

test('fromNode reads the socket, not forwarding headers', () => {
  const req = /** @type {any} */ ({
    method: 'POST',
    headers: { host: 'app.local:8080', 'x-forwarded-for': '192.168.1.5' },
    socket: { remoteAddress: '::ffff:127.0.0.1', encrypted: undefined },
  });
  const info = fromNode(req);
  assert.deepEqual(info, { method: 'POST', host: 'app.local:8080', remoteAddr: '::ffff:127.0.0.1', headers: req.headers, tls: false });
  assert.deepEqual(new Proxies().clientOf(info), { client: '127.0.0.1', local: false });
});

test('limiter', () => {
  let now = 0;
  const l = new Limiter({ max: 3, windowMs: 60_000, now: () => now });
  const k = limitKey('1.2.3.4', 'AON0829');
  assert.equal(k, limitKey('1.2.3.4', 'aon0829'), 'key not case-insensitive');
  for (let i = 0; i < 3; i++) {
    assert.equal(l.blocked(k), false, 'blocked early');
    l.fail(k);
  }
  assert.equal(l.blocked(k), true, 'not blocked');
  now += 61_000;
  assert.equal(l.blocked(k), false, 'window did not end');
  l.fail(k);
  l.success(k);
  assert.equal(l.blocked(k), false, 'success did not clear');
  const d = new Limiter();
  assert.equal(d.max, 10);
  assert.equal(d.windowMs, 15 * 60 * 1000);
});

// ---- 2.0: second step (TOTP), single sign-on (OIDC), bounded verify, isMachine ----------------------

test('conformance: totp_rfc6238', () => {
  for (const c of cases.totp_rfc6238) {
    assert.equal(_hotp(Buffer.from(c.key_ascii), Math.floor(c.time / 30), c.digits, c.alg.toLowerCase()), c.code, `${c.alg} at ${c.time}`);
  }
});

test('conformance: totp_verify', () => {
  for (const c of cases.totp_verify) {
    assert.equal(totpVerify(c.secret, c.code, c.last_step, c.now), c.ok ? c.step : null, c.name);
  }
});

test('conformance: totp_uri', () => {
  for (const c of cases.totp_uri) assert.equal(totpURI(c.issuer, c.account, c.secret), c.uri);
});

test('conformance: backup_code', () => {
  for (const c of cases.backup_code) {
    if (c.hash) {
      assert.equal(hashBackupCode(c.input), c.hash, c.name);
      continue;
    }
    const before = [...c.hashes];
    assert.deepEqual(useBackupCode(c.input, c.hashes), { ok: c.ok, rest: c.left }, c.name);
    assert.deepEqual(c.hashes, before, `${c.name}: input changed`);
  }
});

test('conformance: second_step', async () => {
  for (const c of cases.second_step) {
    let clock = 1800000000;
    const s = new SecondStep({ now: () => clock });
    /** @type {string[]} */
    const tokens = [];
    for (const [i, st] of c.steps.entries()) {
      const tok = st.token === 'last' ? tokens.at(-1) : st.token === 'first' ? tokens[0] : 'unknown';
      if (st.op === 'begin') tokens.push(s.begin(st.user));
      else if (st.op === 'advance') clock += st.seconds;
      else if (st.op === 'peek') assert.equal(s.peek(/** @type {string} */ (tokens.at(-1))) ?? '', st.user, `${c.name} step ${i}`);
      else if (st.op === 'check') {
        let got;
        let user = '';
        try {
          const r = await s.check(/** @type {string} */ (tok), async () => {
            if (st.fn === 'error') throw new Error('check failed');
            return st.fn === 'ok';
          });
          user = r.user;
          got = r.ok ? 'ok' : 'wrong';
        } catch (e) {
          got = e instanceof StepEndedError ? 'ended' : /** @type {Error} */ (e).message === 'check failed' ? 'error' : String(e);
        }
        assert.equal(got, st.want, `${c.name} step ${i}`);
        if (st.user) assert.equal(user, st.user, `${c.name} step ${i}: user`);
      } else throw new Error(`unknown op ${st.op}`);
    }
  }
});

test('conformance: pkce', () => {
  for (const c of cases.pkce) assert.equal(pkceChallenge(c.verifier), c.challenge);
});

/** @param {() => unknown} fn */
function kind(fn) {
  try {
    return { value: fn(), kind: 'ok' };
  } catch (e) {
    if (e instanceof OIDCError) return { value: undefined, kind: e.kind };
    throw e;
  }
}

test('conformance: oidc_flow', () => {
  for (const c of cases.oidc_flow) {
    const cfg = c.config;
    let clock = 1800000000;
    const o = new OIDC({ issuer: cfg.issuer, clientId: cfg.client_id, redirectUrl: cfg.redirect_url,
      authorizationEndpoint: cfg.authorization_endpoint, scopes: cfg.scopes, now: () => clock });
    /** @type {any[]} */
    const starts = [];
    /** @type {string[]} */
    const states = [];
    /** @type {string[]} */
    const challenges = [];
    for (const [i, st] of c.steps.entries()) {
      if (st.op === 'advance') clock += st.seconds;
      else if (st.op === 'start') {
        const r = kind(() => o.start());
        assert.equal(r.kind, st.want, `${c.name} step ${i}`);
        if (!r.value) continue;
        const s = /** @type {any} */ (r.value);
        if (st.url_prefix) assert.ok(s.url.startsWith(st.url_prefix), s.url);
        const q = new URL(s.url).searchParams;
        for (const [k, v] of Object.entries(st.params ?? {})) assert.equal(q.get(k), v, `${c.name}: ${k}`);
        assert.ok(q.get('state').length >= 22 && q.get('nonce').length >= 22 && q.get('code_challenge') && s.binding.length >= 43);
        starts.push(s);
        states.push(/** @type {string} */ (q.get('state')));
        challenges.push(/** @type {string} */ (q.get('code_challenge')));
      } else if (st.op === 'callback') {
        /** @param {string} which @param {string[]} list */
        const pick = (which, list) => (which === 'last' ? list.at(-1) : which === 'first' ? list[0] : which === 'none' ? '' : newToken());
        /** @type {Record<string, string>} */
        const q = {};
        const state = pick(st.state, states);
        if (state) q.state = state;
        if (st.code) q.code = st.code;
        if (st.error) q.error = st.error;
        {
          // A callback uses up its state, so each step tries one query form: objects and URLSearchParams alternate.
          const query = i % 2 ? new URLSearchParams(q) : q;
          const r = kind(() => o.callback(query, /** @type {string} */ (pick(st.binding, starts.map((x) => x.binding)))));
          assert.equal(r.kind, st.want, `${c.name} step ${i}`);
          if (!r.value) continue;
          const cb = /** @type {any} */ (r.value);
          assert.equal(pkceChallenge(cb.verifier), challenges[st.state === 'first' ? 0 : challenges.length - 1]);
          assert.ok(cb.code === st.code && cb.redirectUrl === cfg.redirect_url && cb.nonce);
          assert.deepEqual(Object.fromEntries(o.tokenForm(cb)), { grant_type: 'authorization_code', code: st.code,
            redirect_uri: cfg.redirect_url, client_id: cfg.client_id, code_verifier: cb.verifier });
        }
      } else throw new Error(`unknown op ${st.op}`);
    }
  }
});

/** @param {unknown} v */
const jwtPart = (v) => Buffer.from(JSON.stringify(v)).toString('base64url');

test('conformance: id_token', () => {
  for (const c of cases.id_token) {
    const tok = c.claims ? `${jwtPart(c.header ?? { alg: 'RS256', kid: 'main', typ: 'JWT' })}.${jwtPart(c.claims)}.c2ln` : c.token;
    const r = kind(() => checkIDToken(tok, c.issuer, c.client_id, c.nonce, c.now));
    if (c.ok) {
      assert.equal(r.kind, 'ok', c.name);
      assert.equal(/** @type {any} */ (r.value).subject, c.sub, c.name);
    } else assert.equal(r.kind, c.error, c.name);
  }
});

test('conformance: oidc_endpoint, oidc_discovery, subject_key', () => {
  for (const c of cases.oidc_endpoint) assert.equal(kind(() => checkEndpoint(c.url)).kind === 'ok', c.ok, c.url);
  for (const c of cases.oidc_discovery) assert.equal(kind(() => checkDiscovery(c.issuer, c.doc)).kind === 'ok', c.ok, c.name);
  for (const c of cases.subject_key) assert.equal(subjectKey(c.issuer, c.sub), c.key);
});

test('conformance: hash_verify_bounded', async () => {
  for (const c of cases.hash_verify_bounded) {
    const { ok } = await verify(c.password, c.hash, { maxCost: c.max });
    assert.equal(ok, c.ok, c.name);
  }
});

test('conformance: machine', () => {
  for (const c of cases.machine) {
    for (const remote of c.peer === 'not-an-ip' ? [c.peer] : [c.peer, `${c.peer.includes(':') ? `[${c.peer}]` : c.peer}:12345`]) {
      for (const h of [lower(c.headers), new Headers(c.headers)]) assert.equal(isMachine(remote, h), c.machine, `${c.name} (${remote})`);
    }
  }
});

test('totp round trip', () => {
  const s = newTOTPSecret();
  assert.equal(s.length, 32);
  assert.notEqual(s, newTOTPSecret());
  const now = 1800000000;
  const step = totpVerify(s, totpCode(s, now), 0, now);
  assert.equal(step, totpStep(now));
  assert.equal(totpVerify(s, totpCode(s, now), /** @type {number} */ (step), now), null);
});

test('backup codes', () => {
  const { codes, hashes } = newBackupCodes();
  assert.equal(codes.length, 10);
  assert.equal(new Set(codes).size, 10);
  codes.forEach((c, i) => assert.ok(c.length === 19 && hashBackupCode(c) === hashes[i]));
  const { ok, rest } = useBackupCode(codes[3].toLowerCase(), hashes);
  assert.ok(ok && rest.length === 9 && hashes.length === 10);
  assert.equal(useBackupCode(codes[3], rest).ok, false);
});

test('second step: busy while check awaits, cap', async () => {
  const s = new SecondStep({ max: 2 });
  const tok = s.begin('aon0829');
  /** @type {() => void} */
  let release = () => {};
  const first = s.check(tok, () => new Promise((r) => { release = () => r(false); }));
  await assert.rejects(s.check(tok, () => true), StepBusyError);
  release();
  assert.deepEqual(await first, { user: 'aon0829', ok: false });
  assert.deepEqual(await s.check(tok, () => true), { user: 'aon0829', ok: true });
  s.begin('a');
  s.begin('b');
  assert.throws(() => s.begin('c'), PendingFullError);
});

test('oidc: pending cap and checkIDToken method', () => {
  const o = new OIDC({ issuer: 'https://idp.example/', clientId: 'c', redirectUrl: 'https://app.example/cb',
    authorizationEndpoint: 'https://idp.example/auth', max: 2, now: () => 1000 });
  o.start();
  o.start();
  assert.equal(kind(() => o.start()).kind, 'full');
  const tok = `${jwtPart({ alg: 'RS256' })}.${jwtPart({ iss: 'https://idp.example', aud: 'c', sub: 's1', exp: 2000, iat: 990, nonce: 'n1' })}.x`;
  assert.equal(o.checkIDToken(tok, { code: 'c', verifier: 'v', nonce: 'n1', redirectUrl: 'x' }).key, 'https://idp.example|s1');
});

// 2.0.1 sections: id_token_from and oidc_link.

/** @param {() => any} fn */
function kind201(fn) {
  try {
    return [fn(), 'ok'];
  } catch (e) {
    if (e instanceof OIDCError) return [null, e.kind];
    throw e;
  }
}

test('conformance: id_token_from', () => {
  for (const c of cases.id_token_from) {
    const [got, kind] = kind201(() => idTokenFrom(c.answer));
    if (c.ok) assert.deepEqual([got, kind], [c.id_token, 'ok'], c.name);
    else assert.deepEqual([got, kind], [null, 'id_token'], c.name);
  }
});

test('conformance: sso_second_step', () => {
  for (const c of cases.sso_second_step) {
    assert.equal(ssoNeedsSecondStep(c.admin, c.provider_two_factor), c.second_step, c.name);
  }
});

test('conformance: oidc_link', () => {
  for (const c of cases.oidc_link) {
    const cfg = c.config;
    let clock = 1800000000;
    const o = new OIDC({ issuer: cfg.issuer, clientId: cfg.client_id, redirectUrl: cfg.redirect_url,
      authorizationEndpoint: cfg.authorization_endpoint, now: () => clock });
    /** @type {string[]} */
    const states = [];
    /** @type {string[]} */
    const bindings = [];
    /** @param {string} which @param {string[]} list */
    const pick = (which, list) => ({ last: list.at(-1) ?? '', first: list[0] ?? '', none: '' })[which] ?? newToken();
    for (const [i, st] of c.steps.entries()) {
      if (st.op === 'advance') {
        clock += st.seconds;
      } else if (st.op === 'start' || st.op === 'start_link') {
        const [s, got] = kind201(() => (st.op === 'start' ? o.start() : o.startLink(st.account)));
        assert.equal(got, st.want, `${c.name} step ${i}`);
        if (!s) continue;
        const q = new URL(s.url).searchParams;
        assert.ok(q.get('code_challenge_method') === 'S256' && q.get('nonce'), `${c.name}: full start`);
        states.push(/** @type {string} */ (q.get('state')));
        bindings.push(s.binding);
      } else if (st.op === 'callback') {
        const [cb, got] = kind201(() => o.callback({ state: pick(st.state, states), code: st.code }, pick(st.binding, bindings)));
        assert.equal(got, st.want, `${c.name} step ${i}`);
        if (cb && 'link' in st) assert.equal(cb.link, st.link, `${c.name} step ${i}: link`);
      } else {
        assert.fail(`unknown op ${st.op}`);
      }
    }
  }
});

test('conformance: limiter', () => {
  for (const c of cases.limiter) {
    let clock = 1800000000;
    const lim = new Limiter({ now: () => clock * 1000, maxPerClient: c.max_per_client });
    /** @param {any[]} steps @param {string} at */
    const run = (steps, at) => {
      for (const [i, st] of steps.entries()) {
        const key = limitKey(st.client ?? '', st.name ?? '');
        if (st.op === 'fail') for (let n = 0; n < st.times; n++) lim.fail(key);
        else if (st.op === 'spray') {
          for (let k = 0; k < st.count; k++) for (let n = 0; n < st.times; n++) lim.fail(limitKey(st.client, `${st.prefix}${k}`));
        } else if (st.op === 'success') lim.success(key);
        else if (st.op === 'advance') clock += st.seconds;
        else if (st.op === 'repeat') for (let n = 0; n < st.times; n++) run(st.steps, `${at}${i}.`);
        else if (st.op === 'blocked') assert.equal(lim.blocked(key), st.want, `${c.name} step ${at}${i}`);
        else assert.fail(`unknown op ${st.op}`);
      }
    };
    run(c.steps, '');
  }
});

test('limiter: a key without an address has no address cap', () => {
  const lim = new Limiter();
  for (let i = 0; i < 200; i++) lim.fail(`own key ${i}`);
  assert.ok(!lim.blocked('own key 1') && !lim.blocked('other'));
});
