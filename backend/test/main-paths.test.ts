// Main-path tests against a real PostgreSQL: register and login, guide create/read/update/delete,
// steps, public share links and workspace permissions.
//
// Needs TEST_DATABASE_URL pointing at a Postgres server where the user may CREATE DATABASE,
// e.g. postgres://postgres:postgres@127.0.0.1:5432/postgres. The test makes its own database
// with a random name, runs schema.sql in it, and drops it at the end. Without the variable
// every test here is skipped.
// Run: TEST_DATABASE_URL=... npm test
import test from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

const ADMIN_URL = process.env.TEST_DATABASE_URL;
const skip = ADMIN_URL ? false : "set TEST_DATABASE_URL to run the database tests";

const backendDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const dbName = `sophub_test_${crypto.randomBytes(4).toString("hex")}`;
const PORT = 19500 + Math.floor(Math.random() * 400);
const BASE = `http://127.0.0.1:${PORT}`;
let proc: ChildProcess | undefined;

function dbUrl(name: string) {
  const u = new URL(ADMIN_URL!);
  u.pathname = "/" + name;
  return u.toString();
}

async function adminQuery(sql: string) {
  const c = new pg.Client({ connectionString: ADMIN_URL });
  await c.connect();
  try { await c.query(sql); } finally { await c.end(); }
}

async function req(method: string, url: string, { body, token }: { body?: unknown; token?: string } = {}) {
  const r = await fetch(BASE + url, {
    method,
    headers: { ...(body ? { "content-type": "application/json" } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  let json: any; try { json = JSON.parse(text); } catch { /* not json */ }
  return { status: r.status, json, text };
}

test.before(async () => {
  if (skip) return;
  await adminQuery(`CREATE DATABASE ${dbName}`);
  const c = new pg.Client({ connectionString: dbUrl(dbName) });
  await c.connect();
  try { await c.query(fs.readFileSync(path.join(backendDir, "src", "db", "schema.sql"), "utf8")); } finally { await c.end(); }

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sophub-main-"));
  fs.mkdirSync(path.join(tmp, "uploads"));
  proc = spawn(process.execPath, ["--import", "tsx", path.join("src", "index.ts")], {
    cwd: backendDir,
    env: { ...process.env, PORT: String(PORT), DATABASE_URL: dbUrl(dbName), UPLOAD_DIR: path.join(tmp, "uploads"), JWT_SECRET: "" },
    stdio: "ignore",
  });
  for (let i = 0; i < 75; i++) {
    try { await fetch(BASE + "/health"); return; } catch { await new Promise((r) => setTimeout(r, 200)); }
  }
  throw new Error("server did not start");
});

test.after(async () => {
  if (skip) return;
  proc?.kill();
  await new Promise((r) => setTimeout(r, 300));
  await adminQuery(`DROP DATABASE IF EXISTS ${dbName} WITH (FORCE)`);
});

let alice: { token: string; workspaceId: string };
let bob: { token: string; workspaceId: string };
let guideId: string;

test("API needs a valid token", { skip }, async () => {
  assert.equal((await req("GET", "/workspaces")).status, 401);
  assert.equal((await req("GET", "/guides?workspaceId=" + crypto.randomUUID())).status, 401);
  assert.equal((await req("GET", "/workspaces", { token: "not-a-jwt" })).status, 401);
});

test("register, then login with the right and the wrong password", { skip }, async () => {
  const r = await req("POST", "/auth/register", { body: { email: "alice@example.com", password: "alice-password", name: "Alice", workspaceName: "Ops" } });
  assert.equal(r.status, 201, r.text);
  assert.ok(r.json.token);
  assert.equal(r.json.workspace.name, "Ops");

  assert.equal((await req("POST", "/auth/register", { body: { email: "alice@example.com", password: "alice-password", name: "A" } })).status, 409);
  assert.equal((await req("POST", "/auth/register", { body: { email: "short@example.com", password: "1234", name: "S" } })).status, 400);
  assert.equal((await req("POST", "/auth/login", { body: { email: "alice@example.com", password: "wrong-password" } })).status, 401);

  const l = await req("POST", "/auth/login", { body: { email: "alice@example.com", password: "alice-password" } });
  assert.equal(l.status, 200);
  const ws = await req("GET", "/workspaces", { token: l.json.token });
  assert.equal(ws.status, 200);
  assert.deepEqual(ws.json.workspaces.map((w: any) => w.name), ["Ops"]);
  alice = { token: l.json.token, workspaceId: ws.json.workspaces[0].id };
});

test("create a guide with a step, then read it back and find it in the list", { skip }, async () => {
  const c = await req("POST", "/guides", { token: alice.token, body: { workspaceId: alice.workspaceId, title: "Reset a password" } });
  assert.equal(c.status, 201, c.text);
  guideId = c.json.guide.id;
  assert.equal(c.json.guide.status, "draft");

  const s = await req("POST", "/steps", { token: alice.token, body: { guideId, title: "Open settings", instruction: "Click the gear." } });
  assert.equal(s.status, 201, s.text);
  assert.equal(s.json.step.position, 0);

  const g = await req("GET", `/guides/${guideId}`, { token: alice.token });
  assert.equal(g.status, 200);
  assert.equal(g.json.guide.title, "Reset a password");
  assert.deepEqual(g.json.steps.map((x: any) => x.title), ["Open settings"]);

  const list = await req("GET", `/guides?workspaceId=${alice.workspaceId}`, { token: alice.token });
  assert.equal(list.status, 200);
  assert.deepEqual(list.json.guides.map((x: any) => x.id), [guideId]);
});

test("update a guide; publishing makes a public share link and drafts stay private", { skip }, async () => {
  const u = await req("PATCH", `/guides/${guideId}`, { token: alice.token, body: { title: "Reset a user password", tags: ["it"] } });
  assert.equal(u.status, 200, u.text);
  assert.equal(u.json.guide.title, "Reset a user password");
  assert.deepEqual(u.json.guide.tags, ["it"]);
  assert.equal(u.json.guide.share_slug, null, "no share link while draft");

  assert.equal((await req("PATCH", `/guides/${guideId}`, { token: alice.token, body: { status: "archived" } })).status, 400);

  const p = await req("PATCH", `/guides/${guideId}`, { token: alice.token, body: { status: "published" } });
  assert.equal(p.status, 200);
  const slug = p.json.guide.share_slug;
  assert.ok(slug);
  const pub = await req("GET", `/public/guides/${slug}`);
  assert.equal(pub.status, 200);
  assert.equal(pub.json.steps.length, 1);

  await req("PATCH", `/guides/${guideId}`, { token: alice.token, body: { status: "draft" } });
  assert.equal((await req("GET", `/public/guides/${slug}`)).status, 404, "unpublished guide is no longer public");
});

test("a user from another workspace cannot read, change, delete or add to the guide", { skip }, async () => {
  const r = await req("POST", "/auth/register", { body: { email: "bob@example.com", password: "bobs-password", name: "Bob" } });
  assert.equal(r.status, 201);
  bob = { token: r.json.token, workspaceId: r.json.workspace.id };

  assert.equal((await req("GET", `/guides/${guideId}`, { token: bob.token })).status, 404);
  assert.equal((await req("PATCH", `/guides/${guideId}`, { token: bob.token, body: { title: "pwned" } })).status, 404);
  assert.equal((await req("DELETE", `/guides/${guideId}`, { token: bob.token })).status, 404);
  assert.equal((await req("POST", "/steps", { token: bob.token, body: { guideId, title: "x" } })).status, 404);
  assert.equal((await req("GET", `/guides?workspaceId=${alice.workspaceId}`, { token: bob.token })).status, 403);
  assert.equal((await req("POST", "/guides", { token: bob.token, body: { workspaceId: alice.workspaceId, title: "x" } })).status, 403);
  assert.equal((await req("PUT", `/workspaces/${alice.workspaceId}/branding`, { token: bob.token, body: {} })).status, 404);

  const g = await req("GET", `/guides/${guideId}`, { token: alice.token });
  assert.equal(g.json.guide.title, "Reset a user password", "owner sees the guide unchanged");
  assert.equal(g.json.steps.length, 1);
});

test("delete a guide, then it and its steps are gone", { skip }, async () => {
  assert.equal((await req("DELETE", `/guides/${guideId}`, { token: alice.token })).status, 204);
  assert.equal((await req("GET", `/guides/${guideId}`, { token: alice.token })).status, 404);
  const list = await req("GET", `/guides?workspaceId=${alice.workspaceId}`, { token: alice.token });
  assert.equal(list.json.guides.length, 0);
});
