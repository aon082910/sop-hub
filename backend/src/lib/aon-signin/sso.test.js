// Tests for the optional files seal.js and sso.js (2.1): the shared cases, the key file, and the client over
// real HTTP. An app that copies one of these files runs this test too; one that copies only seal.js can drop
// the sso tests, and the other way round.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { inspect } from 'node:util';
import { OIDCError, pkceChallenge } from './oidc.js';
import { KEY_BYTES, KEY_FILE_NAME, Sealer, keyPath } from './seal.js';
import { SSO, SSO_COOKIE, SSO_MAX_ANSWER, SSO_REFRESH, ssoConfigFromEnv } from './sso.js';

const here = dirname(fileURLToPath(import.meta.url));

function load() {
  const vendored = join(here, 'testdata', 'cases.json');
  const file = existsSync(vendored) ? vendored : join(here, '..', 'conformance', 'cases.json');
  const c = JSON.parse(readFileSync(file, 'utf8'));
  for (const section of ['seal', 'sso_config', 'sso_client']) {
    if (!Array.isArray(c[section]) || c[section].length === 0) throw new Error(`cases.json is missing ${section}`);
  }
  return c;
}
const cases = load();

/** @param {() => Promise<any>} fn @returns {Promise<[any, string]>} */
async function kind(fn) {
  try {
    return [await fn(), 'ok'];
  } catch (e) {
    if (e instanceof OIDCError) return [null, e.kind];
    throw e;
  }
}

/** @param {import('node:test').TestContext} t */
function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'aon-signin-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('conformance: seal', () => {
  for (const c of cases.seal) {
    const s = new Sealer(Buffer.from(c.key, 'hex'));
    assert.equal(s.open(c.sealed, c.account), c.ok ? c.text : null, c.name);
    if ('nonce' in c) assert.equal(s._seal(Buffer.from(c.nonce, 'hex'), c.text, c.account), c.sealed, c.name);
  }
});

test('seal: key file', (t) => {
  const dir = tempDir(t);
  assert.equal(keyPath('', dir), join(dir, 'signin.key'));
  assert.equal(keyPath(undefined, dir, 'totp.key'), join(dir, 'totp.key'));
  assert.equal(keyPath(' /keys/k ', dir), '/keys/k');
  assert.equal(KEY_FILE_NAME, 'signin.key');

  const path = join(dir, 'sub', 'totp.key');
  const s = Sealer.fromFile(path);
  assert.ok(s.created && statSync(path).size === KEY_BYTES);
  if (process.platform !== 'win32') assert.equal(statSync(path).mode & 0o777, 0o600);
  const a = s.seal('secret', 'user:1');
  assert.notEqual(a, s.seal('secret', 'user:1'), 'the nonce must be random');
  const again = Sealer.fromFile(path);
  assert.ok(!again.created);
  assert.equal(again.open(a, 'user:1'), 'secret');
  assert.throws(() => s.seal('secret', ''), TypeError);
  assert.equal(s.open(null, 'user:1'), null);
  assert.equal(s.open(`${a}\n`, 'user:1'), null);
  assert.throws(() => new Sealer(Buffer.alloc(16)), TypeError);
  assert.ok(!inspect(s, { showHidden: true }).includes(readFileSync(path).toString('hex').slice(0, 8)));
});

test('seal: a damaged key file throws and is not replaced', (t) => {
  const dir = tempDir(t);
  for (const size of [0, 31, 33]) {
    const path = join(dir, `k${size}`);
    writeFileSync(path, Buffer.alloc(size));
    assert.throws(() => Sealer.fromFile(path), /not a 32-byte key file/);
    assert.equal(statSync(path).size, size);
  }
});

test('seal: processes that start together share one key', async (t) => {
  const path = join(tempDir(t), 'signin.key');
  const code = `import { Sealer } from ${JSON.stringify(pathToFileURL(join(here, 'seal.js')).href)};
while (Date.now() < ${Date.now() + 1500}); // all at once
const s = Sealer.fromFile(${JSON.stringify(path)}); console.log(JSON.stringify([s.created, s.seal('x', 'user:1')]));`;
  const out = await Promise.all(Array.from({ length: 6 }, () => new Promise((resolve, reject) => {
    const p = spawn(process.execPath, ['--input-type=module', '-e', code], { stdio: ['ignore', 'pipe', 'inherit'] });
    let text = '';
    p.stdout.on('data', (d) => { text += d; });
    p.on('error', reject);
    p.on('close', (n) => (n === 0 ? resolve(JSON.parse(text)) : reject(new Error(`exit ${n}`))));
  })));
  assert.equal(out.filter(([created]) => created).length, 1);
  const s = Sealer.fromFile(path);
  for (const [, sealed] of out) assert.equal(s.open(sealed, 'user:1'), 'x');
});

/** @param {any} data */
const part = (data) => Buffer.from(JSON.stringify(data)).toString('base64url');

/** Answers the provider requests of one step and checks each one. */
function scripted() {
  const p = {
    /** @type {any[]} */ want: [],
    nonce: '',
    challenge: '',
    /** @param {string} url @param {RequestInit} init */
    async fetch(url, init) {
      const x = p.want.shift();
      const method = init.method ?? 'GET';
      assert.ok(x, `unexpected request ${method} ${url}`);
      assert.deepEqual([method, url, init.redirect], [x.method, x.url, 'manual']);
      if (x.form) {
        const form = Object.fromEntries(/** @type {URLSearchParams} */ (init.body));
        assert.equal(pkceChallenge(form.code_verifier), p.challenge);
        delete form.code_verifier;
        assert.deepEqual(form, x.form);
      }
      if (x.fail) throw new TypeError('fetch failed');
      let body = x.text ?? JSON.stringify(x.json ?? null);
      if (x.claims) {
        body = JSON.stringify({ access_token: 'at', id_token: `${part({ alg: 'RS256' })}.${part({ nonce: p.nonce, ...x.claims })}.c2ln` });
      }
      return new Response(body, { status: x.status, headers: x.location ? { location: x.location } : {} });
    },
  };
  return p;
}

test('conformance: sso_config', async () => {
  for (const c of cases.sso_config) {
    const cfg = ssoConfigFromEnv(c.env);
    const good = async () => Response.json({ issuer: cfg.issuer, authorization_endpoint: `${cfg.issuer}/a`, token_endpoint: `${cfg.issuer}/t` });
    const sso = new SSO(cfg, { fetch: good });
    assert.deepEqual([sso.enabled, sso.problem !== ''], [c.on, c.problem], c.name);
    if (c.on) {
      assert.equal(sso.providerTwoFactor, c.provider_two_factor, c.name);
      const q = new URL((await sso.begin()).url).searchParams;
      assert.deepEqual(q.get('scope')?.split(' '), c.scopes, c.name);
    } else {
      assert.equal((await kind(() => sso.begin()))[1], 'config', c.name);
    }
  }
});

test('conformance: sso_client', async () => {
  for (const c of cases.sso_client) {
    let clock = 1800000000;
    const p = scripted();
    const sso = new SSO(ssoConfigFromEnv(c.env), { fetch: p.fetch, now: () => clock });
    let state = '';
    let binding = '';
    for (const [i, st] of c.steps.entries()) {
      const at = `${c.name} step ${i}`;
      p.want = [...(st.http ?? [])];
      if (st.op === 'advance') {
        clock += st.seconds;
      } else if (st.op === 'begin') {
        const [s, got] = await kind(() => sso.begin(st.account));
        assert.equal(got, st.want, at);
        if (s) {
          assert.ok(s.url.startsWith(st.authorization_endpoint ?? ''), `${at}: ${s.url}`);
          const q = new URL(s.url).searchParams;
          state = q.get('state') ?? '';
          p.nonce = q.get('nonce') ?? '';
          p.challenge = q.get('code_challenge') ?? '';
          binding = s.binding;
        }
      } else if (st.op === 'finish') {
        const q = new URLSearchParams({ code: st.code, state: st.state === 'last' ? state : st.state });
        if (st.error) q.set('error', st.error);
        const b = st.binding === 'last' ? binding : st.binding === 'none' ? '' : st.binding;
        const [res, got] = await kind(() => sso.finish(q, b));
        assert.equal(got, st.want, at);
        if (res) assert.deepEqual([res.link, res.claims.key], [st.link, st.key], at);
      } else {
        assert.fail(`unknown op ${st.op}`);
      }
      assert.equal(p.want.length, 0, `${at}: expected requests were not made`);
    }
  }
});

test('sso: binding cookie, hidden secret', () => {
  const cfg = { issuer: 'https://idp.test', clientId: 'app', clientSecret: 'do-not-print', redirectUrl: 'https://app.test/cb' };
  const sso = new SSO(cfg);
  assert.equal(sso.bindingCookie('abc', true), `${SSO_COOKIE}=abc; Path=/; Max-Age=600; HttpOnly; SameSite=Lax; Secure`);
  assert.match(sso.bindingCookie('', false), /^aon_oidc=; Path=\/; Max-Age=0;/);
  assert.equal(sso.bindingFrom('sid=1; aon_oidc=a=b; x=2'), 'a=b');
  assert.equal(sso.bindingFrom('xaon_oidc=a'), '');
  assert.equal(sso.bindingFrom(undefined), '');
  assert.ok(!inspect(sso, { depth: 9, showHidden: true }).includes('do-not-print') && !JSON.stringify(sso).includes('do-not-print'));
});

test('sso: a real server: no redirects, no long answers, one discovery for many starts', async (t) => {
  let mode = 'redirect';
  /** @type {string[]} */
  const seen = [];
  const srv = createServer((req, res) => {
    seen.push(`${req.method} ${req.url}`);
    const url = `http://127.0.0.1:${/** @type {any} */ (srv.address()).port}`;
    const doc = JSON.stringify({ issuer: url, authorization_endpoint: `${url}/a`, token_endpoint: `${url}/t` });
    if (req.method === 'POST') res.writeHead(400).end('{"error":"invalid_grant"}');
    else if (mode === 'redirect' && req.url !== '/elsewhere') res.writeHead(302, { location: '/elsewhere' }).end();
    else res.end(mode === 'long' ? ' '.repeat(SSO_MAX_ANSWER) + doc : doc);
  });
  await new Promise((resolve) => { srv.listen(0, '127.0.0.1', () => resolve(null)); });
  t.after(() => { srv.close(); srv.closeAllConnections(); });
  let clock = Date.now() / 1000;
  const sso = new SSO({ issuer: `http://127.0.0.1:${/** @type {any} */ (srv.address()).port}`, clientId: 'app',
    redirectUrl: 'http://app.test/cb' }, { now: () => clock });
  for (mode of ['redirect', 'long']) assert.equal((await kind(() => sso.discover()))[1], 'discovery', mode);
  assert.ok(!seen.includes('GET /elsewhere'));
  mode = 'good';
  seen.length = 0;
  for (const round of [1, 2]) {
    await Promise.all(Array.from({ length: 20 }, () => sso.begin()));
    assert.equal(seen.length, round);
    clock += SSO_REFRESH;
  }
  const s = await sso.begin();
  const state = new URL(s.url).searchParams.get('state') ?? '';
  assert.equal((await kind(() => sso.finish({ state, code: 'abc' }, s.binding)))[1], 'token');
  assert.equal(seen.at(-1), 'POST /t');
});

test('sso: an error never quotes the answer', async () => {
  const issuer = 'https://idp.test';
  const sso = new SSO({ issuer, clientId: 'app', redirectUrl: 'https://app.test/cb' }, {
    fetch: async (url) => (url.endsWith('/t') ? new Response('do-not-print')
      : Response.json({ issuer, authorization_endpoint: `${issuer}/a`, token_endpoint: `${issuer}/t` })),
  });
  const s = await sso.begin();
  await assert.rejects(sso.finish({ state: new URL(s.url).searchParams.get('state'), code: 'abc' }, s.binding), (e) => {
    assert.ok(e instanceof OIDCError && e.kind === 'token' && !inspect(e).includes('do-not-print'));
    return true;
  });
});

test('the core files do not load the optional ones', () => {
  for (const f of ['index.js', 'hash.js', 'limit.js', 'net.js', 'oidc.js', 'session.js', 'setup.js', 'step.js', 'totp.js']) {
    assert.doesNotMatch(readFileSync(join(here, f), 'utf8'), /from '\.\/(seal|sso)\.js'/, f);
  }
});
