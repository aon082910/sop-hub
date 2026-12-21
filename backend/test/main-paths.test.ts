// Main-path tests against a real PostgreSQL: first-account claim, register and login, guide
// create/read/update/delete, steps, public share links and workspace permissions.
//
// Needs TEST_DATABASE_URL (see test/helpers.ts); every test here is skipped without it.
// Run: TEST_DATABASE_URL=... npm test
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { skip, createDb, dropDb, startServer, Client, claim, type Server } from "./helpers.js";

// Stands in for the built frontend, which the tests do not build.
const PAGE = '<!doctype html><div id="root">SOP-Hub test page</div>';
// What Chrome sends when a page is opened or reloaded.
const PAGE_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8";

let db: string;
let frontend: string;
let server: Server;
let req: (method: string, url: string, opts?: { body?: unknown; client?: Client }) => ReturnType<Client["req"]>;


test.before(async () => {
  if (skip) return;
  db = await createDb();
  frontend = fs.mkdtempSync(path.join(os.tmpdir(), "sophub-page-"));
  fs.writeFileSync(path.join(frontend, "index.html"), PAGE);
  server = await startServer(db, { FRONTEND_DIST: frontend });
  const anon = new Client(server.base);
  req = (method, url, opts = {}) => (opts.client ?? anon).req(method, url, { body: opts.body, noCookie: !opts.client });
});

test.after(async () => {
  if (skip) return;
  await server?.stop();
  await dropDb(db);
  fs.rmSync(frontend, { recursive: true, force: true });
});

let alice: { client: Client; workspaceId: string };
let bob: { client: Client; workspaceId: string };
let guideId: string;

test("API needs a session or a valid token", { skip }, async () => {
  assert.equal((await req("GET", "/workspaces")).status, 401);
  assert.equal((await req("GET", "/guides?workspaceId=" + crypto.randomUUID())).status, 401);
  const c = new Client(server.base);
  assert.equal((await c.req("GET", "/workspaces", { bearer: "not-a-jwt" })).status, 401);
  assert.equal((await c.req("GET", "/workspaces", { bearer: "sh_not-a-real-token" })).status, 401);
  assert.equal((await c.req("GET", "/workspaces", { headers: { cookie: "sophub_session=forged" } })).status, 401);
});

test("a new install has the first account only, claimed with the setup code; then the admin opens registration", { skip }, async () => {
  const status = await req("GET", "/auth/status");
  assert.deepEqual(status.json, { first_run: true, setup_pending: true, setup_local: true, registration_enabled: false, sso_enabled: false });
  assert.equal(
    (await req("POST", "/auth/register", { body: { email: "early@example.com", password: "early-password", name: "E" } })).status,
    403,
    "registration is off by default"
  );

  const admin = new Client(server.base);
  await claim(server, admin, "aon0829", "first-admin-password");
  const me = await admin.req("GET", "/auth/me");
  assert.equal(me.json.user.username, "aon0829");
  assert.equal(me.json.user.role, "admin");
  const ws = await admin.req("GET", "/workspaces");
  assert.deepEqual(ws.json.workspaces.map((w: any) => w.name), ["My Workspace"]);

  assert.equal((await admin.req("PUT", "/auth/settings", { body: { registration_enabled: true } })).status, 200);
  assert.equal((await req("GET", "/auth/status")).json.registration_enabled, true);
});

test("register, then login with the right and the wrong password", { skip }, async () => {
  const reg = new Client(server.base);
  const r = await reg.req("POST", "/auth/register", { body: { email: "alice@example.com", password: "alice-password", name: "Alice", workspaceName: "Ops" } });
  assert.equal(r.status, 201, r.text);
  assert.ok(reg.cookie, "registration signs in");
  assert.equal(r.json.token, undefined, "no bearer token for the browser");
  assert.equal(r.json.workspace.name, "Ops");

  assert.equal((await req("POST", "/auth/register", { body: { email: "alice@example.com", password: "alice-password", name: "A" } })).status, 409);
  assert.equal((await req("POST", "/auth/register", { body: { email: "short@example.com", password: "short-pw", name: "S" } })).status, 400, "12 characters minimum");
  assert.equal((await req("POST", "/auth/login", { body: { email: "alice@example.com", password: "wrong-password" } })).status, 401);

  const client = new Client(server.base);
  const l = await client.req("POST", "/auth/login", { body: { username: "Alice@Example.com", password: "alice-password" } });
  assert.equal(l.status, 200, l.text);
  const ws = await client.req("GET", "/workspaces");
  assert.equal(ws.status, 200);
  assert.deepEqual(ws.json.workspaces.map((w: any) => w.name), ["Ops"]);
  alice = { client, workspaceId: ws.json.workspaces[0].id };
});

test("create a guide with a step, then read it back and find it in the list", { skip }, async () => {
  const c = await req("POST", "/guides", { client: alice.client, body: { workspaceId: alice.workspaceId, title: "Reset a password" } });
  assert.equal(c.status, 201, c.text);
  guideId = c.json.guide.id;
  assert.equal(c.json.guide.status, "draft");

  const s = await req("POST", "/steps", { client: alice.client, body: { guideId, title: "Open settings", instruction: "Click the gear." } });
  assert.equal(s.status, 201, s.text);
  assert.equal(s.json.step.position, 0);

  const g = await req("GET", `/guides/${guideId}`, { client: alice.client });
  assert.equal(g.status, 200);
  assert.equal(g.json.guide.title, "Reset a password");
  assert.deepEqual(g.json.steps.map((x: any) => x.title), ["Open settings"]);

  const list = await req("GET", `/guides?workspaceId=${alice.workspaceId}`, { client: alice.client });
  assert.equal(list.status, 200);
  assert.deepEqual(list.json.guides.map((x: any) => x.id), [guideId]);
});

test("opening /guides/<id> in the browser gives the page; an API request gives JSON", { skip }, async () => {
  const url = `/guides/${guideId}`;
  const page = { headers: { accept: PAGE_ACCEPT }, raw: true };

  for (const client of [alice.client, new Client(server.base)]) {
    const r = await client.req("GET", url, page);
    assert.equal(r.status, 200, "signed in or not: the page handles the sign-in");
    assert.match(r.headers.get("content-type") ?? "", /^text\/html/);
    assert.equal(r.text, PAGE);
    assert.match(r.headers.get("vary") ?? "", /\bAccept\b/, "the cached page is not reused for the API");
  }

  // fetch() sends Accept: */*, as the frontend and the extension do.
  for (const accept of ["*/*", "application/json"]) {
    const r = await alice.client.req("GET", url, { headers: { accept } });
    assert.equal(r.status, 200);
    assert.match(r.headers.get("content-type") ?? "", /^application\/json/);
    assert.equal(r.json.guide.id, guideId);
    assert.match(r.headers.get("vary") ?? "", /\bAccept\b/, "the cached JSON is not reused for the page");
  }
  const anon = await new Client(server.base).req("GET", url);
  assert.equal(anon.status, 401);
  assert.equal(anon.text.includes(PAGE), false);

  // Only that one path is shared: other API paths answer as the API whatever the browser asks for.
  const list = await alice.client.req("GET", `/guides?workspaceId=${alice.workspaceId}`, page);
  assert.match(list.headers.get("content-type") ?? "", /^application\/json/);
});

test("update a guide; publishing makes a public share link and drafts stay private", { skip }, async () => {
  const u = await req("PATCH", `/guides/${guideId}`, { client: alice.client, body: { title: "Reset a user password", tags: ["it"] } });
  assert.equal(u.status, 200, u.text);
  assert.equal(u.json.guide.title, "Reset a user password");
  assert.deepEqual(u.json.guide.tags, ["it"]);
  assert.equal(u.json.guide.share_slug, null, "no share link while draft");

  assert.equal((await req("PATCH", `/guides/${guideId}`, { client: alice.client, body: { status: "archived" } })).status, 400);

  const p = await req("PATCH", `/guides/${guideId}`, { client: alice.client, body: { status: "published" } });
  assert.equal(p.status, 200);
  const slug = p.json.guide.share_slug;
  assert.ok(slug);
  const pub = await req("GET", `/public/guides/${slug}`);
  assert.equal(pub.status, 200);
  assert.equal(pub.json.steps.length, 1);

  await req("PATCH", `/guides/${guideId}`, { client: alice.client, body: { status: "draft" } });
  assert.equal((await req("GET", `/public/guides/${slug}`)).status, 404, "unpublished guide is no longer public");
});

test("a user from another workspace cannot read, change, delete or add to the guide", { skip }, async () => {
  const client = new Client(server.base);
  const r = await client.req("POST", "/auth/register", { body: { email: "bob@example.com", password: "bobs-password", name: "Bob" } });
  assert.equal(r.status, 201);
  bob = { client, workspaceId: r.json.workspace.id };

  assert.equal((await req("GET", `/guides/${guideId}`, { client: bob.client })).status, 404);
  assert.equal((await req("PATCH", `/guides/${guideId}`, { client: bob.client, body: { title: "pwned" } })).status, 404);
  assert.equal((await req("DELETE", `/guides/${guideId}`, { client: bob.client })).status, 404);
  assert.equal((await req("POST", "/steps", { client: bob.client, body: { guideId, title: "x" } })).status, 404);
  assert.equal((await req("GET", `/guides?workspaceId=${alice.workspaceId}`, { client: bob.client })).status, 403);
  assert.equal((await req("POST", "/guides", { client: bob.client, body: { workspaceId: alice.workspaceId, title: "x" } })).status, 403);
  assert.equal((await req("PUT", `/workspaces/${alice.workspaceId}/branding`, { client: bob.client, body: {} })).status, 404);

  const g = await req("GET", `/guides/${guideId}`, { client: alice.client });
  assert.equal(g.json.guide.title, "Reset a user password", "owner sees the guide unchanged");
  assert.equal(g.json.steps.length, 1);
});

test("delete a guide, then it and its steps are gone", { skip }, async () => {
  assert.equal((await req("DELETE", `/guides/${guideId}`, { client: alice.client })).status, 204);
  assert.equal((await req("GET", `/guides/${guideId}`, { client: alice.client })).status, 404);
  const list = await req("GET", `/guides?workspaceId=${alice.workspaceId}`, { client: alice.client });
  assert.equal(list.json.guides.length, 0);
});
