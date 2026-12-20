// AoN Sign-In 2.0.1 in SOP-Hub, end to end on a real PostgreSQL: the second step with an authenticator app
// (S-2FA-*), the capture extension with a second step, single sign-on with a fake OpenID Connect provider
// (S-OIDC-*), the admin's hand bind and OIDC_PROVIDER_2FA, reset-password, Referrer-Policy and a write
// posted like a plain-HTTP LAN browser: Origin and no Sec-Fetch-Site (S-CSRF-6).
//
// Needs TEST_DATABASE_URL (see test/helpers.ts); skipped without it.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { skip, backendDir, createDb, dropDb, query, dbUrl, startServer, Client, claim, type Server } from "./helpers.js";
import { startFakeProvider, type FakeProvider } from "./oidcFake.js";
import { totpCode } from "../src/lib/aon-signin/index.js";

const PASSWORD = "correct-horse-battery";
const REDIRECT = "http://sophub.test/auth/oidc/callback";

// Three codes per secret with rising steps (the app accepts one step before and after the current one, and
// never a step it has seen, S-2FA-1). Each secret's steps count from the time it was set up, so a test that
// crosses a 30-second boundary still has three usable codes.
const bases = new Map<string, number>();
const codeAt = (secret: string, k: number) => {
  if (!bases.has(secret)) bases.set(secret, Math.floor(Date.now() / 1000));
  return totpCode(secret, bases.get(secret)! + 30 * k);
};

async function register(server: Server, admin: Client, username: string): Promise<Client> {
  await admin.req("PUT", "/auth/settings", { body: { registration_enabled: true } });
  const c = new Client(server.base);
  const r = await c.req("POST", "/auth/register", { body: { email: `${username}@example.com`, username, password: PASSWORD, name: username } });
  assert.equal(r.status, 201, r.text);
  return c;
}

/** Turns the second step on for a signed-in account; returns the secret and the backup codes. Uses step -1. */
async function enrol(c: Client) {
  const begin = await c.req("POST", "/auth/2fa/begin");
  assert.equal(begin.status, 200, begin.text);
  assert.match(begin.json.uri, /^otpauth:\/\/totp\/SOP-Hub:/);
  assert.match(begin.json.qr ?? "", /<svg/);
  assert.equal((await c.req("POST", "/auth/2fa/enable", { body: { code: "000000" } })).status, 400);
  const on = await c.req("POST", "/auth/2fa/enable", { body: { code: codeAt(begin.json.secret, -1) } });
  assert.equal(on.status, 200, on.text);
  assert.equal(on.json.backup_codes.length, 10);
  return { secret: begin.json.secret as string, backup: on.json.backup_codes as string[] };
}

/** Follows /auth/oidc/start in `c`, signs in at the fake provider as `who` and returns the callback answer. */
async function ssoRound(c: Client, fake: FakeProvider, who: { sub: string; name?: string }, startPath = "/auth/oidc/start") {
  const start = await c.req("GET", startPath, { manual: true });
  assert.equal(start.status, 302, start.text);
  const { code, state } = fake.issue(start.location, who);
  return c.req("GET", `/auth/oidc/callback?code=${code}&state=${encodeURIComponent(state)}`, { manual: true });
}

test("second step, extension, single sign-on, hand bind, reset-password, Referrer-Policy (AoN Sign-In 2.0.1)", { skip }, async (t) => {
  const fake = await startFakeProvider();
  const db = await createDb();
  const server = await startServer(db, {
    OIDC_ISSUER: fake.base,
    OIDC_CLIENT_ID: "sop-hub",
    OIDC_CLIENT_SECRET: "test-only-secret",
    OIDC_REDIRECT_URL: REDIRECT,
  });
  t.after(async () => {
    await server.stop();
    await dropDb(db);
    fake.close();
  });
  const admin = new Client(server.base);
  await claim(server, admin, "aon0829", PASSWORD);
  const userRow = async (username: string) => (await query(db, "SELECT * FROM users WHERE username = $1", [username])).rows[0];

  await t.test("sign-in with the second step: pending step, code, no replay, backup codes (S-2FA-1, 2, 4, 5)", async () => {
    const bob = await register(server, admin, "bob");
    const { secret, backup } = await enrol(bob);
    const row = await userRow("bob");
    assert.ok(row.totp_secret && !row.totp_secret.includes(secret), "the secret is stored sealed");
    assert.equal(row.totp_pending, null);
    assert.equal(JSON.parse(row.backup_codes).length, 10);
    assert.match(server.log(), /made the key file for authenticator secrets/);

    const c = new Client(server.base);
    const p = await c.req("POST", "/auth/login", { body: { username: "bob", password: PASSWORD } });
    assert.equal(p.status, 200);
    assert.deepEqual(p.json, { second_step: true }, "a right password makes no session yet");
    assert.equal(c.cookie, "");
    assert.ok(c.jar.get("sophub_2fa"));
    assert.match(p.headers.getSetCookie().join("\n"), /sophub_2fa=[^;]+;.*HttpOnly/i);
    assert.equal((await c.req("GET", "/auth/me")).status, 401);
    assert.equal((await c.req("POST", "/auth/login/code", { body: { code: "000000" } })).status, 401);
    const used = codeAt(secret, 0);
    const ok = await c.req("POST", "/auth/login/code", { body: { code: used } });
    assert.equal(ok.status, 200, ok.text);
    assert.equal(ok.json.user.username, "bob");
    assert.ok(c.cookie);
    const me = await c.req("GET", "/auth/me");
    assert.equal(me.json.security.totp, true);
    assert.equal(me.json.security.session_kind, "password");

    // The same code never works twice; the email reaches the same account and the same second step.
    const c2 = new Client(server.base);
    assert.deepEqual((await c2.req("POST", "/auth/login", { body: { username: "bob@example.com", password: PASSWORD } })).json, { second_step: true });
    assert.equal((await c2.req("POST", "/auth/login/code", { body: { code: used } })).status, 401, "no replay");
    assert.equal((await c2.req("POST", "/auth/login/code", { body: { code: backup[0] } })).status, 200, "a backup code works");
    const c3 = new Client(server.base);
    await c3.req("POST", "/auth/login", { body: { username: "bob", password: PASSWORD } });
    assert.equal((await c3.req("POST", "/auth/login/code", { body: { code: backup[0] } })).status, 401, "a backup code works once");
    assert.equal((await c3.req("GET", "/auth/me")).status, 401);
    assert.equal((await bob.req("GET", "/auth/me")).json.security.backup_codes_left, 9);
    assert.match(server.log(), /backup code used user="bob"/);
    assert.doesNotMatch(server.log(), new RegExp(backup[0]), "codes are never logged");
  });

  await t.test("the limiter counts the right password and every wrong code (S-2FA-5)", async () => {
    await register(server, admin, "carol");
    const carol = new Client(server.base);
    await carol.req("POST", "/auth/login", { body: { username: "carol", password: PASSWORD } });
    await enrol(carol);
    const c = new Client(server.base);
    assert.deepEqual((await c.req("POST", "/auth/login", { body: { username: "carol", password: PASSWORD } })).json, { second_step: true }); // 1
    for (let i = 0; i < 4; i++) assert.equal((await c.req("POST", "/auth/login/code", { body: { code: "000000" } })).status, 401); // 2..5
    const fifth = await c.req("POST", "/auth/login/code", { body: { code: "000000" } }); // 6
    assert.equal(fifth.status, 401);
    assert.equal(fifth.json.step_ended, true, "5 wrong codes end the pending step");
    assert.equal((await c.req("POST", "/auth/login/code", { body: { code: "000000" } })).json.step_ended, true);
    // The email counts toward the same counter as the username.
    assert.deepEqual((await c.req("POST", "/auth/login", { body: { username: "carol@example.com", password: PASSWORD } })).json, { second_step: true }); // 7
    for (let i = 0; i < 3; i++) await c.req("POST", "/auth/login/code", { body: { code: "000000" } }); // 8..10
    assert.equal((await c.req("POST", "/auth/login", { body: { username: "carol", password: PASSWORD } })).status, 429, "blocked with the right password");
    assert.equal((await c.req("POST", "/auth/extension-token", { body: { username: "carol", password: PASSWORD } })).status, 429);
  });

  await t.test("8 pending steps race with one code: exactly one session (S-2FA-1)", async () => {
    await register(server, admin, "dave");
    const dave = new Client(server.base);
    await dave.req("POST", "/auth/login", { body: { username: "dave", password: PASSWORD } });
    const { secret } = await enrol(dave);
    const clients = Array.from({ length: 8 }, () => new Client(server.base));
    for (const c of clients) assert.deepEqual((await c.req("POST", "/auth/login", { body: { username: "dave", password: PASSWORD } })).json, { second_step: true });
    const code = codeAt(secret, 0);
    const answers = await Promise.all(clients.map((c) => c.req("POST", "/auth/login/code", { body: { code } })));
    assert.equal(answers.filter((a) => a.status === 200).length, 1, answers.map((a) => a.status).join(","));
  });

  await t.test("turning it off and new backup codes need the password and a code (S-2FA-3, S-2FA-4)", async () => {
    await register(server, admin, "erin");
    const erin = new Client(server.base);
    await erin.req("POST", "/auth/login", { body: { username: "erin", password: PASSWORD } });
    const { secret, backup } = await enrol(erin);
    assert.equal((await erin.req("POST", "/auth/2fa/backup-codes", { body: { password: "wrong-password-here", code: codeAt(secret, 0) } })).status, 401);
    const fresh = await erin.req("POST", "/auth/2fa/backup-codes", { body: { password: PASSWORD, code: codeAt(secret, 0) } });
    assert.equal(fresh.status, 200);
    assert.equal(fresh.json.backup_codes.length, 10);
    assert.equal((await erin.req("POST", "/auth/2fa/disable", { body: { password: PASSWORD, code: backup[1] } })).status, 401, "the old set is gone");
    assert.equal((await erin.req("POST", "/auth/2fa/disable", { body: { password: PASSWORD, code: fresh.json.backup_codes[0] } })).status, 204);
    assert.equal((await userRow("erin")).totp_secret, null);
    const c = new Client(server.base);
    assert.equal((await c.req("POST", "/auth/login", { body: { username: "erin", password: PASSWORD } })).json.user.username, "erin");
  });

  await t.test("the capture extension sends the code with the password", async () => {
    await register(server, admin, "fred");
    const fred = new Client(server.base);
    await fred.req("POST", "/auth/login", { body: { username: "fred", password: PASSWORD } });
    const { secret } = await enrol(fred);
    const ext = new Client(server.base);
    const none = await ext.req("POST", "/auth/extension-token", { body: { username: "fred", password: PASSWORD }, raw: true });
    assert.equal(none.status, 401);
    assert.equal(none.json.second_step, true);
    assert.equal((await ext.req("POST", "/auth/extension-token", { body: { username: "fred", password: PASSWORD, code: "000000" }, raw: true })).status, 401);
    const ok = await ext.req("POST", "/auth/extension-token", { body: { username: "fred", password: PASSWORD, code: codeAt(secret, 0) }, raw: true });
    assert.equal(ok.status, 201, ok.text);
    assert.match(ok.json.token, /^sh_/);
  });

  await t.test("single sign-on: no account unless the admin allows it; made accounts are members (S-OIDC-7, 8)", async () => {
    const anon = new Client(server.base);
    assert.equal((await anon.req("GET", "/auth/status")).json.sso_enabled, true);
    const start = await anon.req("GET", "/auth/oidc/start", { manual: true });
    assert.equal(start.status, 302);
    assert.ok(start.location.startsWith(`${fake.base}/authorize?`));
    assert.match(start.headers.getSetCookie().join("\n"), /sophub_oidc=[^;]+;.*HttpOnly/i);

    const refused = await ssoRound(new Client(server.base), fake, { sub: "s-gina", name: "gina" });
    assert.equal(refused.status, 302);
    assert.match(refused.location, /^\/login\?sso_error=/);
    assert.equal(await userRow("gina"), undefined);

    assert.equal((await admin.req("PUT", "/auth/settings", { body: { sso_create_accounts: true } })).json.sso_create_accounts, true);
    const gina = new Client(server.base);
    const made = await ssoRound(gina, fake, { sub: "s-gina", name: "gina" });
    assert.equal(made.status, 302, made.text);
    assert.equal(made.location, "/");
    assert.ok(gina.cookie);
    const me = await gina.req("GET", "/auth/me");
    assert.equal(me.json.user.role, "member");
    assert.equal(me.json.security.source, "sso");
    assert.equal(me.json.security.session_kind, "sso");
    assert.equal((await gina.req("GET", "/workspaces")).json.workspaces.length, 1, "with its own workspace");
    const row = await userRow("gina");
    assert.equal(row.password_hash, "!sso");
    assert.equal(row.oidc_key, `${fake.base}|s-gina`);
    assert.equal(fake.tokenForms.at(-1)!.client_secret, "test-only-secret", "client_secret_post");
    assert.doesNotMatch(server.log(), /test-only-secret/);

    // Again: the same key reaches the same account; no password works for it.
    const again = new Client(server.base);
    assert.equal((await ssoRound(again, fake, { sub: "s-gina", name: "renamed" })).location, "/");
    assert.equal((await again.req("GET", "/auth/me")).json.user.username, "gina");
    assert.equal((await again.req("POST", "/auth/2fa/begin")).status, 400, "an SSO account has no second step here");
    assert.equal((await again.req("POST", "/auth/change-password", { body: { currentPassword: "!sso", newPassword: PASSWORD } })).status, 400);
    for (const pw of ["!sso", ""]) {
      assert.notEqual((await anon.req("POST", "/auth/login", { body: { username: "gina", password: pw } })).status, 200);
    }

    // Never an account named like the admin, and never the admin's account by name (S-OIDC-8).
    const asAdmin = await ssoRound(new Client(server.base), fake, { sub: "s-evil", name: "aon0829" });
    assert.match(asAdmin.location, /^\/login\?sso_error=/);
    assert.equal((await userRow("aon0829")).oidc_key, null);

    // An answer for another browser (no binding cookie) is refused (S-OIDC-3).
    const thief = new Client(server.base);
    const startOther = await new Client(server.base).req("GET", "/auth/oidc/start", { manual: true });
    const { code, state } = fake.issue(startOther.location, { sub: "s-gina", name: "gina" });
    const stolen = await thief.req("GET", `/auth/oidc/callback?code=${code}&state=${encodeURIComponent(state)}`, { manual: true });
    assert.match(stolen.location, /^\/login\?sso_error=/);
    assert.equal(thief.cookie, "");
  });

  await t.test("the admin binds single sign-on by hand; its SSO sign-in still asks for the code (S-OIDC-8, S-OIDC-10)", async () => {
    // Needs the second step first.
    assert.equal((await admin.req("POST", "/auth/oidc/link", { body: { password: PASSWORD, code: "000000" } })).status, 409);
    const { secret, backup } = await enrol(admin);
    assert.equal((await admin.req("POST", "/auth/oidc/link", { body: { password: PASSWORD, code: backup[0] } })).status, 401, "a backup code is not enough");
    const link = await admin.req("POST", "/auth/oidc/link", { body: { password: PASSWORD, code: codeAt(secret, 0) } });
    assert.equal(link.status, 200, link.text);
    // The callback must come in the admin's own session.
    const { code, state } = fake.issue(link.json.url, { sub: "s-joseph", name: "aon0829" });
    const elsewhere = await new Client(server.base).req("GET", `/auth/oidc/callback?code=${code}&state=${encodeURIComponent(state)}`, { manual: true });
    assert.match(elsewhere.location, /^\/(login\?sso_error|settings\?sso_link=Single%20sign-on%20was%20not%20linked)/);
    assert.equal((await userRow("aon0829")).oidc_key, null);

    const link2 = await admin.req("POST", "/auth/oidc/link", { body: { password: PASSWORD, code: codeAt(secret, 1) } });
    const r2 = fake.issue(link2.json.url, { sub: "s-joseph", name: "aon0829" });
    const bound = await admin.req("GET", `/auth/oidc/callback?code=${r2.code}&state=${encodeURIComponent(r2.state)}`, { manual: true });
    assert.equal(bound.location, `/settings?sso_link=${encodeURIComponent("Single sign-on is linked to this account.")}`);
    assert.equal((await userRow("aon0829")).oidc_key, `${fake.base}|s-joseph`);
    assert.match(server.log(), /single sign-on bound by hand user="aon0829"/);
    assert.equal((await admin.req("POST", "/auth/2fa/disable", { body: { password: PASSWORD, code: backup[1] } })).status, 409, "unlink first");

    // The admin's SSO sign-in makes a pending second step, not a session.
    const c = new Client(server.base);
    const sso = await ssoRound(c, fake, { sub: "s-joseph", name: "aon0829" });
    assert.equal(sso.location, "/login?second_step=1");
    assert.equal(c.cookie, "");
    const done = await c.req("POST", "/auth/login/code", { body: { code: backup[2] } }); // codes -1, 0 and 1 are used
    assert.equal(done.status, 200, done.text);
    const me = await c.req("GET", "/auth/me");
    assert.equal(me.json.security.session_kind, "sso");
    assert.equal(me.json.security.sso_bound, true);
    // Unlinking needs a password session.
    assert.equal((await c.req("POST", "/auth/oidc/unlink", { body: { password: PASSWORD, code: backup[1] } })).status, 403);
  });

  await t.test("reset-password removes the second step and the SSO link (S-SETUP-7)", async () => {
    const r = spawnSync(process.execPath, ["--import", "tsx", path.join("src", "cli.ts"), "reset-password", "aon0829"], {
      cwd: backendDir,
      env: { ...process.env, DATABASE_URL: dbUrl(db) },
      encoding: "utf8",
    });
    assert.equal(r.status, 0, r.stderr + r.stdout);
    const row = await userRow("aon0829");
    assert.equal(row.password_hash, "");
    assert.equal(row.totp_secret, null);
    assert.equal(row.backup_codes, null);
    assert.equal(row.oidc_key, null);
    const sso = spawnSync(process.execPath, ["--import", "tsx", path.join("src", "cli.ts"), "reset-password", "gina"], {
      cwd: backendDir,
      env: { ...process.env, DATABASE_URL: dbUrl(db) },
      encoding: "utf8",
    });
    assert.equal(sso.status, 1, "an SSO account has no password to reset");
    assert.equal((await userRow("gina")).password_hash, "!sso");
  });

  await t.test("Referrer-Policy and a write from a plain-HTTP LAN browser (S-CSRF-6)", async () => {
    const page = await fetch(server.base + "/auth/status");
    assert.equal(page.headers.get("referrer-policy"), "same-origin");
    // A browser on http://<LAN address> sends Origin and no Sec-Fetch-Site.
    const lan = new Client(server.base);
    await lan.req("POST", "/auth/login", { body: { username: "erin", password: PASSWORD } });
    assert.ok(lan.cookie);
    const origin = { origin: server.base, "content-type": "text/plain" };
    assert.equal((await lan.req("POST", "/auth/logout", { raw: true, headers: origin })).status, 204);
    const evil = new Client(server.base);
    await evil.req("POST", "/auth/login", { body: { username: "erin", password: PASSWORD } });
    assert.equal((await evil.req("POST", "/auth/logout", { raw: true, headers: { origin: "http://evil.example" } })).status, 403);
    assert.equal((await evil.req("POST", "/auth/logout", { raw: true, headers: { origin: "null" } })).status, 403);
  });
});

test("OIDC_PROVIDER_2FA on: a hand-bound admin's SSO sign-in skips SOP-Hub's own second step (S-OIDC-8)", { skip }, async (t) => {
  const fake = await startFakeProvider();
  const db = await createDb();
  const server = await startServer(db, {
    OIDC_ISSUER: fake.base,
    OIDC_CLIENT_ID: "sop-hub",
    OIDC_REDIRECT_URL: REDIRECT,
    OIDC_PROVIDER_2FA: "on",
  });
  t.after(async () => {
    await server.stop();
    await dropDb(db);
    fake.close();
  });
  await claim(server, new Client(server.base), "aon0829", PASSWORD);
  await query(db, "UPDATE users SET oidc_key = $1 WHERE username = 'aon0829'", [`${fake.base}|s-joseph`]);
  const c = new Client(server.base);
  const r = await ssoRound(c, fake, { sub: "s-joseph", name: "aon0829" });
  assert.equal(r.location, "/");
  const me = await c.req("GET", "/auth/me");
  assert.equal(me.json.user.role, "admin");
  assert.equal(me.json.security.session_kind, "sso");
  assert.equal(fake.tokenForms.at(-1)!.client_secret, undefined, "a public client sends no secret");
});
