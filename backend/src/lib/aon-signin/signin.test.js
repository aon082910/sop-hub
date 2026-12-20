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
} from './index.js';

const here = dirname(fileURLToPath(import.meta.url));

// In this repo the cases live in ../conformance/. In an app's vendored copy, put cases.json in testdata/.
function load() {
  const vendored = join(here, 'testdata', 'cases.json');
  const file = existsSync(vendored) ? vendored : join(here, '..', 'conformance', 'cases.json');
  const c = JSON.parse(readFileSync(file, 'utf8'));
  // A missing section must fail, never pass with zero cases.
  for (const section of ['hash_verify', 'password_policy', 'setup_code_normalize', 'client', 'origin', 'write', 'setup']) {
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
    for (const h of [headers, new Headers(headers)]) {
      const got = proxies.checkWrite({ method: c.method, host: c.host, remoteAddr, headers: h }, c.allowed);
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
