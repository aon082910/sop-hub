// AoN Sign-In 2.1.0 in SOP-Hub: what the release before it stored still works after the update. The second
// step's sealed secret, the backup codes and the single sign-on links of two accounts are written here the
// way SOP-Hub 1.2.0 wrote them (its own sealing code, copied below, and a key file made earlier), then a
// server that runs the 2.1.0 module starts on that database. Also the address cap of the limiter (S-RATE-4)
// seen through a trusted proxy.
//
// Needs TEST_DATABASE_URL (see test/helpers.ts); skipped without it.
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { skip, createDb, dropDb, query, startServer, Client, claim } from "./helpers.js";
import { startFakeProvider } from "./oidcFake.js";
import { totpCode, newTOTPSecret } from "../src/lib/aon-signin/index.js";

const PASSWORD = "correct-horse-battery";

// ---- SOP-Hub 1.2.0's sealing, copied from its services/secondStep.ts -------------------------------------
function legacySeal(key: Buffer, userId: string, secret: string): string {
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", key, nonce);
  c.setAAD(Buffer.from(`user:${userId}`, "utf8"));
  const body = Buffer.concat([c.update(secret, "utf8"), c.final()]);
  return Buffer.concat([nonce, body, c.getAuthTag()]).toString("base64");
}
// 1.2.0 stored backup codes as SHA-256 (hex) of the code in upper case without dashes, as a JSON list.
const legacyBackupHash = (code: string) => crypto.createHash("sha256").update(code.replace(/-/g, "").toUpperCase()).digest("hex");

// A write like a plain-HTTP LAN browser makes it: a real Origin and no Sec-Fetch-Site.
const post = (c: Client, base: string, url: string, body: unknown) => c.req("POST", url, { body, raw: true, headers: { origin: base } });

test("data written by SOP-Hub 1.2.0 (sealed secret, backup codes, SSO links, key file) works under 2.1.0", { skip }, async (t) => {
  const fake = await startFakeProvider();
  const db = await createDb();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sophub-upgrade-"));
  const key = crypto.randomBytes(32);
  const keyFile = path.join(dir, "totp.key");
  fs.writeFileSync(keyFile, key, { mode: 0o600 });
  const env = {
    SOPHUB_KEY_FILE: keyFile,
    OIDC_ISSUER: fake.base,
    OIDC_CLIENT_ID: "sop-hub",
    OIDC_REDIRECT_URL: "http://sophub.test/auth/oidc/callback",
  };
  let server = await startServer(db, env);
  t.after(async () => {
    await server.stop();
    await dropDb(db);
    fake.close();
  });
  await claim(server, new Client(server.base), "aon0829", PASSWORD);
  await server.stop();

  // The state 1.2.0 leaves: the admin has the second step on and a key bound by hand; a member made at a
  // first single sign-on has a key.
  const secret = newTOTPSecret();
  const backup = ["ABCD-EFGH-JKMN-PQRS", "TVWX-YZ23-4567-8901", "ZZZZ-2222-3333-4444"];
  const adminId: string = (await query(db, "SELECT id FROM users WHERE username = 'aon0829'")).rows[0].id;
  await query(db, "UPDATE users SET totp_secret = $1, totp_last_step = 0, backup_codes = $2, oidc_key = $3 WHERE id = $4", [
    legacySeal(key, adminId, secret),
    JSON.stringify(backup.map(legacyBackupHash)),
    `${fake.base}|sub-joseph`,
    adminId,
  ]);
  await query(db, "INSERT INTO users (username, email, password_hash, name, role, source, oidc_key) VALUES ('alice', NULL, '!sso', 'alice', 'member', 'sso', $1)", [
    `${fake.base}|sub-alice`,
  ]);

  server = await startServer(db, env);
  assert.deepEqual(fs.readFileSync(keyFile), key, "the key file is the one 1.2.0 made, untouched");
  assert.doesNotMatch(server.log(), /made the key file/);

  const passwordStep = async () => {
    const c = new Client(server.base);
    const p = await post(c, server.base, "/auth/login", { username: "aon0829", password: PASSWORD });
    assert.equal(p.status, 200, p.text);
    assert.deepEqual(p.json, { second_step: true });
    return c;
  };
  const now = Math.floor(Date.now() / 1000);

  const c1 = await passwordStep();
  const viaCode = await post(c1, server.base, "/auth/login/code", { code: totpCode(secret, now) });
  assert.equal(viaCode.status, 200, viaCode.text);
  const me = await c1.req("GET", "/auth/me");
  assert.equal(me.json.security.totp, true);
  assert.equal(me.json.security.backup_codes_left, 3);
  assert.equal(me.json.security.sso_bound, true);
  const replay = await post(await passwordStep(), server.base, "/auth/login/code", { code: totpCode(secret, now) });
  assert.equal(replay.status, 401, "the step 1.2.0 had seen is not accepted twice");

  const c2 = await passwordStep();
  const viaBackup = await post(c2, server.base, "/auth/login/code", { code: backup[1].toLowerCase().replace(/-/g, " ") });
  assert.equal(viaBackup.status, 200, viaBackup.text);
  assert.equal((await c2.req("GET", "/auth/me")).json.security.backup_codes_left, 2);
  assert.equal((await post(await passwordStep(), server.base, "/auth/login/code", { code: backup[1] })).status, 401, "a used backup code is gone");

  // Single sign-on: the bound member signs in by the key; the hand-bound admin still gets the second step.
  const sso = async (who: { sub: string; name?: string }) => {
    const c = new Client(server.base);
    const start = await c.req("GET", "/auth/oidc/start", { manual: true });
    assert.equal(start.status, 302, start.text);
    assert.ok(c.jar.has("sophub_oidc"), "the binding cookie keeps its name");
    const { code, state } = fake.issue(start.location, who);
    const cb = await c.req("GET", `/auth/oidc/callback?code=${code}&state=${encodeURIComponent(state)}`, { manual: true });
    return { c, cb };
  };
  const member = await sso({ sub: "sub-alice", name: "renamed" });
  assert.equal(member.cb.location, "/");
  assert.equal((await member.c.req("GET", "/auth/me")).json.user.username, "alice");
  const admin = await sso({ sub: "sub-joseph", name: "aon0829" });
  assert.equal(admin.cb.location, "/login?second_step=1");
  const done = await post(admin.c, server.base, "/auth/login/code", { code: backup[2] });
  assert.equal(done.status, 200, done.text);
  assert.equal((await admin.c.req("GET", "/auth/me")).json.security.session_kind, "sso");
});

test("a key file that is lost: the sealed secret does not open, a backup code still signs in, the log says so (S-2FA-9)", { skip }, async (t) => {
  const db = await createDb();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sophub-lostkey-"));
  const key = crypto.randomBytes(32);
  const keyFile = path.join(dir, "totp.key");
  fs.writeFileSync(keyFile, key, { mode: 0o600 });
  let server = await startServer(db, { SOPHUB_KEY_FILE: keyFile });
  t.after(async () => {
    await server.stop();
    await dropDb(db);
  });
  await claim(server, new Client(server.base), "aon0829", PASSWORD);
  await server.stop();
  const secret = newTOTPSecret();
  const adminId: string = (await query(db, "SELECT id FROM users WHERE username = 'aon0829'")).rows[0].id;
  await query(db, "UPDATE users SET totp_secret = $1, backup_codes = $2 WHERE id = $3", [
    legacySeal(key, adminId, secret),
    JSON.stringify([legacyBackupHash("ABCD-EFGH-JKMN-PQRS")]),
    adminId,
  ]);
  fs.rmSync(keyFile);
  server = await startServer(db, { SOPHUB_KEY_FILE: keyFile });
  await new Promise((r) => setTimeout(r, 300));
  assert.match(server.log(), /made the key file/);
  assert.match(server.log(), /old key file is missing/);
  const c = new Client(server.base);
  const p = await post(c, server.base, "/auth/login", { username: "aon0829", password: PASSWORD });
  assert.deepEqual(p.json, { second_step: true }, 'a secret that does not open is never "second step off"');
  assert.equal((await post(c, server.base, "/auth/login/code", { code: totpCode(secret, Math.floor(Date.now() / 1000)) })).status, 401);
  assert.equal((await post(c, server.base, "/auth/login/code", { code: "ABCD-EFGH-JKMN-PQRS" })).status, 200);
});

test("address cap behind a trusted proxy: 50 failures from one client block it for every name, not another client (S-RATE-4)", { skip }, async (t) => {
  const db = await createDb();
  const server = await startServer(db, { TRUSTED_PROXIES: "127.0.0.1" });
  t.after(async () => {
    await server.stop();
    await dropDb(db);
  });
  await claim(server, new Client(server.base), "aon0829", PASSWORD);
  const attempt = (name: string, client: string) =>
    new Client(server.base).req("POST", "/auth/login", {
      body: { username: name, password: "not-the-password-0" },
      raw: true,
      headers: { origin: server.base, "x-forwarded-for": client },
    });
  for (let i = 0; i < 50; i++) {
    const r = await attempt(`spray${i % 5}`, "203.0.113.7"); // five names, ten tries each: no per-name limit blocks first
    assert.equal(r.status, 401, `try ${i}: ${r.text}`);
  }
  assert.equal((await attempt("never-tried-before", "203.0.113.7")).status, 429);
  assert.equal((await attempt("never-tried-before", "203.0.113.8")).status, 401, "another client address is not blocked");
});
