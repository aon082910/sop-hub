// SOP-Hub's sign-in against the AoN Sign-In Spec 2.0.1, end to end on a real PostgreSQL: first-login
// setup code, cloudflared traffic not local, cookie flags, cross-site writes, extension tokens,
// password change, rate limit, reset-password and the upgrade from a 1.0.x database.
// The module's own conformance cases run from src/lib/aon-signin/signin.test.js.
//
// Needs TEST_DATABASE_URL (see test/helpers.ts); skipped without it.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import bcrypt from "bcryptjs";
import { skip, backendDir, createDb, dropDb, migrate, query, dbUrl, startServer, Client, claim, OLD_SCHEMA, type Server } from "./helpers.js";

const PASSWORD = "correct-horse-battery";

test("fresh install: setup code, tunnel traffic, cookies, cross-site writes, tokens, password change, rate limit, reset-password", { skip }, async (t) => {
  const db = await createDb();
  const server = await startServer(db);
  t.after(async () => {
    await server.stop();
    await dropDb(db);
  });
  const anon = new Client(server.base);

  await t.test("the setup code is in the log only (S-SETUP-3, S-SETUP-8)", async () => {
    const code = await server.nextCode(0);
    assert.match(server.log(), /created the first account "aon0829"/);
    const status = await anon.req("GET", "/auth/status");
    assert.ok(!status.text.includes(code));
    assert.ok(!status.text.includes("aon0829"), "status does not name the account (S-RATE-3)");
    assert.equal((await anon.req("POST", "/auth/login", { body: { username: "aon0829", password: "anything-at-all" } })).status, 401);
  });

  await t.test("cloudflared on the same host is not local (S-NET-4, S-SETUP-6)", async () => {
    const code = await server.nextCode(0);
    for (const h of [{ "cf-connecting-ip": "203.0.113.9" }, { "x-forwarded-for": "203.0.113.9" }, { forwarded: "for=203.0.113.9" }]) {
      const r = await anon.req("POST", "/auth/setup", { body: { username: "aon0829", code, password: PASSWORD, repeat: PASSWORD }, headers: h });
      assert.equal(r.status, 403, JSON.stringify(h));
    }
    assert.equal((await anon.req("GET", "/auth/status", { headers: { "cf-connecting-ip": "203.0.113.9" } })).json.setup_local, false);
  });

  const admin = new Client(server.base);
  await t.test("a bad password keeps the code; a wrong code does not claim (S-SETUP-9)", async () => {
    const code = await server.nextCode(0);
    const short = await admin.req("POST", "/auth/setup", { body: { username: "aon0829", code, password: "too-short", repeat: "too-short" } });
    assert.equal(short.status, 400);
    const mismatch = await admin.req("POST", "/auth/setup", { body: { username: "aon0829", code, password: PASSWORD, repeat: PASSWORD + "x" } });
    assert.equal(mismatch.status, 400);
    const wrong = await admin.req("POST", "/auth/setup", { body: { username: "aon0829", code: "0000-0000-0000-0000", password: PASSWORD, repeat: PASSWORD } });
    assert.equal(wrong.status, 401);
    assert.equal(server.codes().length, 1, "still the same code");
    const ok = await admin.req("POST", "/auth/setup", { body: { username: "aon0829", code: code.toLowerCase().replaceAll("-", " "), password: PASSWORD, repeat: PASSWORD } });
    assert.equal(ok.status, 200, ok.text);
    const again = await anon.req("POST", "/auth/setup", { body: { username: "aon0829", code, password: PASSWORD, repeat: PASSWORD } });
    assert.equal(again.status, 404, "nothing left to claim");
    assert.ok(!server.log().includes(PASSWORD), "no password in the log (S-LOG-1)");
  });

  await t.test("session cookie flags and a hashed token in the database (S-SESS-1..3, S-PASS-1)", async () => {
    const c = new Client(server.base);
    const r = await c.req("POST", "/auth/login", { body: { username: "AON0829", password: PASSWORD } });
    assert.equal(r.status, 200, r.text);
    const set = r.headers.get("set-cookie")!;
    assert.match(set, /HttpOnly/);
    assert.match(set, /SameSite=Lax/);
    assert.match(set, /Path=\//);
    assert.doesNotMatch(set, /Secure/, "plain http: no Secure flag");
    const token = c.cookie.split("=")[1];
    assert.equal(token.length, 43, "32 random bytes, base64url");
    const rows = await query(db, "SELECT token_hash FROM sessions");
    assert.ok(rows.rows.every((x) => x.token_hash !== token && /^[0-9a-f]{64}$/.test(x.token_hash)));
    const u = await query(db, "SELECT password_hash FROM users WHERE username = 'aon0829'");
    assert.match(u.rows[0].password_hash, /^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);

    const https = await new Client(server.base).req("POST", "/auth/login", {
      body: { username: "aon0829", password: PASSWORD },
      headers: { "x-forwarded-proto": "https" },
    });
    assert.doesNotMatch(https.headers.get("set-cookie")!, /Secure/, "X-Forwarded-Proto from an untrusted peer is ignored");
  });

  await t.test("writes with the cookie must be same-origin (S-CSRF-1, 2, 4, 6)", async () => {
    const ws = (await admin.req("GET", "/workspaces")).json.workspaces[0].id;
    const body = { workspaceId: ws, title: "csrf" };
    const host = new URL(server.base).host;
    const cases: Array<[Record<string, string>, boolean, boolean, string]> = [
      // headers, raw (no X-AoN-Request), JSON body, expected pass
      [{ "sec-fetch-site": "cross-site", origin: "https://evil.example" }, true, true, "cross-site"],
      [{ "sec-fetch-site": "same-site", origin: "https://other.aonserver.com" }, true, true, "same-site sibling"],
      [{ origin: "https://evil.example" }, true, true, "foreign Origin"],
      [{ origin: "null", "sec-fetch-site": "cross-site" }, true, true, "sandboxed frame"],
    ].map(([h, raw, json, name]) => [h as Record<string, string>, raw as boolean, json as boolean, name as string]);
    for (const [headers, raw, , name] of cases) {
      assert.equal((await admin.req("POST", "/guides", { body, headers, raw })).status, 403, name);
    }
    const created = await admin.req("POST", "/guides", { body, headers: { origin: `http://${host}`, "sec-fetch-site": "same-origin" }, raw: true });
    assert.equal(created.status, 201, "same-origin browser write");
    const id = created.json.guide.id;
    assert.equal((await admin.req("DELETE", `/guides/${id}`, { raw: true })).status, 403, "script with no JSON and no X-AoN-Request");
    assert.equal((await admin.req("DELETE", `/guides/${id}`, { raw: true, headers: { origin: "null", "sec-fetch-site": "same-origin" } })).status, 204, "no-referrer page");
  });

  let extToken = "";
  await t.test("extension tokens: sh_ prefix, hashed, capture routes only, listed, revocable (S-TOK-1)", async () => {
    const ext = new Client(server.base);
    // The extension popup sends Origin: chrome-extension://<id>; that request sets no cookie.
    const bad = await ext.req("POST", "/auth/extension-token", { body: { username: "aon0829", password: "wrong-password-here" }, raw: true, headers: { origin: "chrome-extension://abc" } });
    assert.equal(bad.status, 401);
    const r = await ext.req("POST", "/auth/extension-token", { body: { email: "aon0829", password: PASSWORD, name: "Chrome" }, raw: true, headers: { origin: "chrome-extension://abc" } });
    assert.equal(r.status, 201, r.text);
    extToken = r.json.token;
    assert.match(extToken, /^sh_[A-Za-z0-9_-]{43}$/);
    assert.equal(ext.cookie, "", "no session cookie for the extension");
    const stored = await query(db, "SELECT token_hash FROM api_tokens");
    assert.ok(stored.rows.every((x) => x.token_hash !== extToken && /^[0-9a-f]{64}$/.test(x.token_hash)));

    const ws = await ext.req("GET", "/workspaces", { bearer: extToken, raw: true });
    assert.equal(ws.status, 200);
    const wsId = ws.json.workspaces[0].id;
    const png = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]).toString("base64");
    const cap = await ext.req("POST", "/capture/batch", {
      bearer: extToken,
      raw: true,
      headers: { origin: "chrome-extension://abc" },
      body: { workspaceId: wsId, guideTitle: "Captured", steps: [{ title: "a", instruction: "", screenshotBase64: png, clickXPct: 10, clickYPct: 20 }] },
    });
    assert.equal(cap.status, 201, cap.text);
    assert.equal((await ext.req("GET", `/guides/${cap.json.guideId}`, { bearer: extToken })).status, 403, "token cannot read guides");
    assert.equal((await ext.req("PATCH", `/guides/${cap.json.guideId}`, { bearer: extToken, body: { title: "x" } })).status, 403);
    assert.equal((await ext.req("GET", "/auth/me", { bearer: extToken })).status, 403);
    assert.equal((await ext.req("GET", "/auth/tokens", { bearer: extToken })).status, 403);

    const list = await admin.req("GET", "/auth/tokens");
    assert.equal(list.json.tokens.length, 1);
    assert.equal(list.json.tokens[0].name, "Chrome");
    assert.ok(list.json.tokens[0].last_used_at, "last-used time is kept");
    assert.ok(!list.text.includes(extToken));

    assert.equal((await ext.req("DELETE", "/auth/extension-token", { bearer: extToken })).status, 204, "the extension's log out");
    assert.equal((await ext.req("GET", "/workspaces", { bearer: extToken })).status, 401);

    const second = (await ext.req("POST", "/auth/extension-token", { body: { username: "aon0829", password: PASSWORD }, raw: true })).json.token;
    const id = (await admin.req("GET", "/auth/tokens")).json.tokens[0].id;
    assert.equal((await admin.req("DELETE", `/auth/tokens/${id}`)).status, 204, "revoked in Settings");
    assert.equal((await ext.req("GET", "/workspaces", { bearer: second })).status, 401);
    extToken = (await ext.req("POST", "/auth/extension-token", { body: { username: "aon0829", password: PASSWORD }, raw: true })).json.token;
  });

  await t.test("a password change ends the other sessions only (S-SESS-4)", async () => {
    const other = new Client(server.base);
    await other.req("POST", "/auth/login", { body: { username: "aon0829", password: PASSWORD } });
    assert.equal((await other.req("GET", "/auth/me")).status, 200);
    const NEW = "a-brand-new-password";
    assert.equal((await admin.req("POST", "/auth/change-password", { body: { currentPassword: "wrong-one-here", newPassword: NEW } })).status, 401);
    assert.equal((await admin.req("POST", "/auth/change-password", { body: { currentPassword: PASSWORD, newPassword: "short" } })).status, 400);
    assert.equal((await admin.req("POST", "/auth/change-password", { body: { currentPassword: PASSWORD, newPassword: NEW, repeat: NEW } })).status, 204);
    assert.equal((await other.req("GET", "/auth/me")).status, 401, "other session ended");
    assert.equal((await admin.req("GET", "/auth/me")).status, 200, "this session kept");
    assert.equal((await admin.req("POST", "/auth/change-password", { body: { currentPassword: NEW, newPassword: PASSWORD } })).status, 204);
  });

  await t.test("10 failures in 15 minutes block that address and username (S-RATE-1, 3)", async () => {
    const c = new Client(server.base);
    for (let i = 0; i < 10; i++) {
      const r = await c.req("POST", "/auth/login", { body: { username: "nobody-here", password: "wrong-password-" + i } });
      assert.equal(r.status, 401);
      assert.equal(r.json.error, "Wrong username or password.");
    }
    assert.equal((await c.req("POST", "/auth/login", { body: { username: "nobody-here", password: "x".repeat(12) } })).status, 429);
    assert.equal((await c.req("POST", "/auth/login", { body: { username: "aon0829", password: PASSWORD } })).status, 200, "other usernames are not blocked");
  });

  await t.test("sign-out ends the session", async () => {
    const c = new Client(server.base);
    await c.req("POST", "/auth/login", { body: { username: "aon0829", password: PASSWORD } });
    const cookie = c.cookie;
    assert.equal((await c.req("POST", "/auth/logout")).status, 204);
    assert.equal((await c.req("GET", "/auth/me", { headers: { cookie } })).status, 401);
  });

  await t.test("reset-password clears the password, ends sessions and tokens; the health check logs a new code (S-SETUP-7)", async () => {
    const seen = server.codes().length;
    const r = spawnSync(process.execPath, ["--import", "tsx", path.join("src", "cli.ts"), "reset-password"], {
      cwd: backendDir,
      env: { ...process.env, DATABASE_URL: dbUrl(db), AUTH_USERNAME: "" },
      encoding: "utf8",
    });
    assert.equal(r.status, 0, r.stderr + r.stdout);
    assert.match(r.stdout, /The password of "aon0829" is cleared/);
    assert.doesNotMatch(r.stdout, /[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}/, "the command prints no code");
    assert.equal((await admin.req("GET", "/auth/me")).status, 401);
    assert.equal((await anon.req("GET", "/workspaces", { bearer: extToken })).status, 401);
    await anon.req("GET", "/health");
    const code = await server.nextCode(seen);
    assert.notEqual(code, server.codes()[seen - 1]);
    const again = new Client(server.base);
    const ok = await again.req("POST", "/auth/setup", { body: { username: "aon0829", code, password: PASSWORD, repeat: PASSWORD } });
    assert.equal(ok.status, 200, ok.text);

    const none = spawnSync(process.execPath, ["--import", "tsx", path.join("src", "cli.ts"), "reset-password", "no-such-user"], {
      cwd: backendDir,
      env: { ...process.env, DATABASE_URL: dbUrl(db) },
      encoding: "utf8",
    });
    assert.equal(none.status, 1);
  });

  await t.test("registration stays off unless an admin turns it on (S-ACCT-4)", async () => {
    assert.equal((await anon.req("POST", "/auth/register", { body: { email: "x@example.com", password: PASSWORD, name: "X" } })).status, 403);
    const member = new Client(server.base);
    assert.equal((await member.req("PUT", "/auth/settings", { body: { registration_enabled: true } })).status, 401);
  });

  await t.test("single sign-on is off by default: its routes answer 404 (2.0.1 section 11)", async () => {
    assert.equal((await anon.req("GET", "/auth/status")).json.sso_enabled, false);
    assert.equal((await anon.req("GET", "/auth/oidc/start", { manual: true })).status, 404);
    assert.equal((await anon.req("GET", "/auth/oidc/callback?code=x&state=y", { manual: true })).status, 404);
  });
});

test("upgrade from a 1.0.x database: logins and data survive, bcrypt is re-hashed, no new account", { skip }, async (t) => {
  const db = await createDb(OLD_SCHEMA);
  // What SOP-Hub 1.0.x left behind: an email account with a bcryptjs $2a$ hash, role 'member', and a guide.
  const oldHash = bcrypt.hashSync("old-password", 10).replace(/^\$2b\$/, "$2a$");
  const u = await query(db, "INSERT INTO users (email, password_hash, name) VALUES ('joseph@example.com', $1, 'Joseph') RETURNING id", [oldHash]);
  const ws = await query(db, "INSERT INTO workspaces (name, owner_id) VALUES ('Home', $1) RETURNING id", [u.rows[0].id]);
  await query(db, "INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'admin')", [ws.rows[0].id, u.rows[0].id]);
  await query(db, "INSERT INTO guides (workspace_id, author_id, title) VALUES ($1, $2, 'Old guide')", [ws.rows[0].id, u.rows[0].id]);
  // 1.0.x compared emails case-sensitively, so two accounts may differ only in case.
  for (const [email, pw] of [["Case@example.com", "upper-password"], ["case@example.com", "lower-password"]]) {
    const h = bcrypt.hashSync(pw, 10).replace(/^\$2b\$/, "$2a$");
    await query(db, "INSERT INTO users (email, password_hash, name, created_at) VALUES ($1, $2, $1, now() + interval '1 minute')", [email, h]);
  }

  await migrate(db); // as entrypoint.sh runs migrate.js before the server
  const server = await startServer(db);
  t.after(async () => {
    await server.stop();
    await dropDb(db);
  });

  assert.equal(server.codes().length, 0, "no account waits for a code");
  assert.doesNotMatch(server.log(), /created the first account/);
  assert.match(server.log(), /"joseph@example.com" \(the oldest account\) is now admin/);
  const status = await new Client(server.base).req("GET", "/auth/status");
  assert.equal(status.json.first_run, false);
  assert.equal(status.json.setup_pending, false);

  const c = new Client(server.base);
  const r = await c.req("POST", "/auth/login", { body: { email: "joseph@example.com", password: "old-password" } });
  assert.equal(r.status, 200, "an old password shorter than 12 characters still signs in");
  assert.equal(r.json.user.role, "admin");
  const after = await query(db, "SELECT password_hash FROM users WHERE id = $1", [u.rows[0].id]);
  assert.match(after.rows[0].password_hash, /^\$argon2id\$v=19\$m=19456,t=2,p=1\$/, "re-hashed at sign-in (S-PASS-3)");
  const guides = await c.req("GET", `/guides?workspaceId=${ws.rows[0].id}`);
  assert.deepEqual(guides.json.guides.map((g: any) => g.title), ["Old guide"]);
  assert.equal((await query(db, "SELECT COUNT(*)::int AS n FROM users WHERE username IS NOT NULL")).rows[0].n, 0, "no aon0829 added");
  for (const [email, pw] of [["Case@example.com", "upper-password"], ["case@example.com", "lower-password"]]) {
    const r2 = await new Client(server.base).req("POST", "/auth/login", { body: { email, password: pw } });
    assert.equal(r2.status, 200, `${email} signs in with its own password`);
    assert.equal(r2.json.user.email, email);
  }

  // A second start (and migrate) changes nothing.
  await migrate(db);
  const c2 = new Client(server.base);
  assert.equal((await c2.req("POST", "/auth/login", { body: { username: "joseph@example.com", password: "old-password" } })).status, 200);
});
