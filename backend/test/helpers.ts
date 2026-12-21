// Shared helpers for the database tests: a throwaway database, the server in a child process (its log
// is read for setup codes, the only way to get one: AoN Sign-In S-SETUP-8) and a cookie-keeping client.
//
// Needs TEST_DATABASE_URL pointing at a Postgres server where the user may CREATE DATABASE,
// e.g. postgres://postgres:postgres@127.0.0.1:5432/postgres. Without it the database tests are skipped.
import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

export const ADMIN_URL = process.env.TEST_DATABASE_URL;
export const skip = ADMIN_URL ? false : "set TEST_DATABASE_URL to run the database tests";
export const backendDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");

const SCHEMA = fs.readFileSync(path.join(backendDir, "src", "db", "schema.sql"), "utf8");
/** schema.sql as it was before the sign-in section (SOP-Hub 1.0.x), for upgrade tests. */
export const OLD_SCHEMA = SCHEMA.slice(0, SCHEMA.indexOf("-- ---- Sign-in"));

export function dbUrl(name: string) {
  const u = new URL(ADMIN_URL!);
  u.pathname = "/" + name;
  return u.toString();
}

async function adminQuery(sql: string) {
  const c = new pg.Client({ connectionString: ADMIN_URL });
  await c.connect();
  try {
    await c.query(sql);
  } finally {
    await c.end();
  }
}

/** Runs SQL in the test database. */
export async function query(name: string, sql: string, params: unknown[] = []) {
  const c = new pg.Client({ connectionString: dbUrl(name) });
  await c.connect();
  try {
    return await c.query(sql, params);
  } finally {
    await c.end();
  }
}

/** Makes an empty database with a random name. `schema` defaults to the full schema.sql. */
export async function createDb(schema: string = SCHEMA): Promise<string> {
  const name = `sophub_test_${crypto.randomBytes(4).toString("hex")}`;
  await adminQuery(`CREATE DATABASE ${name}`);
  await query(name, schema);
  return name;
}

/** Applies schema.sql, as migrate.ts does at every start. */
export async function migrate(name: string) {
  await query(name, SCHEMA);
}

export async function dropDb(name: string) {
  await adminQuery(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
}

const CODE_RE = /setup code ([0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4})/g;

export interface Server {
  base: string;
  log: () => string;
  /** Setup codes seen in the log so far, oldest first. */
  codes: () => string[];
  /** Waits until the log holds more than `seen` setup codes and returns the newest. */
  nextCode: (seen: number, timeoutMs?: number) => Promise<string>;
  stop: () => Promise<void>;
}

/** A free port from the system. A random number in a fixed range collided now and then when test files run in parallel. */
function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address() as net.AddressInfo;
      s.close(() => resolve(port));
    });
  });
}

export async function startServer(db: string, env: Record<string, string> = {}): Promise<Server> {
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sophub-test-"));
  fs.mkdirSync(path.join(tmp, "uploads"));
  let out = "";
  const proc: ChildProcess = spawn(process.execPath, ["--import", "tsx", path.join("src", "index.ts")], {
    cwd: backendDir,
    env: {
      ...process.env,
      PORT: String(port),
      DATABASE_URL: dbUrl(db),
      UPLOAD_DIR: path.join(tmp, "uploads"),
      AUTH_USERNAME: "",
      TRUSTED_PROXIES: "",
      ...env,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  proc.stdout!.on("data", (d) => (out += d));
  proc.stderr!.on("data", (d) => (out += d));
  const codes = () => [...out.matchAll(CODE_RE)].map((m) => m[1]);
  for (let i = 0; i < 100; i++) {
    if (proc.exitCode !== null) throw new Error(`server exited:\n${out}`);
    try {
      await fetch(base + "/health");
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 200));
    }
    if (i === 99) throw new Error(`server did not start:\n${out}`);
  }
  return {
    base,
    log: () => out,
    codes,
    async nextCode(seen, timeoutMs = 10000) {
      const end = Date.now() + timeoutMs;
      while (Date.now() < end) {
        const c = codes();
        if (c.length > seen) return c[c.length - 1];
        await new Promise((r) => setTimeout(r, 100));
      }
      throw new Error(`no new setup code in the log:\n${out}`);
    },
    async stop() {
      proc.kill();
      await new Promise((r) => setTimeout(r, 300));
    },
  };
}

export interface Reply {
  status: number;
  json: any;
  text: string;
  headers: Headers;
  /** The Location header of a redirect (with `manual`). */
  location: string;
}

/**
 * A browser-like client: keeps the session cookie (in `cookie`) and the other cookies SOP-Hub sets (the
 * second-step and single sign-on cookies, in `jar`) and, like SOP-Hub's own frontend, sends
 * X-AoN-Request: 1 (S-CSRF-2) unless `raw` is set. `manual` does not follow a redirect.
 */
export class Client {
  cookie = "";
  jar = new Map<string, string>();
  constructor(private base: string) {}

  async req(
    method: string,
    url: string,
    opts: { body?: unknown; bearer?: string; headers?: Record<string, string>; raw?: boolean; noCookie?: boolean; manual?: boolean } = {}
  ): Promise<Reply> {
    const headers: Record<string, string> = {};
    if (!opts.raw) headers["x-aon-request"] = "1";
    if (opts.body !== undefined) headers["content-type"] = "application/json";
    const cookies = [this.cookie, ...[...this.jar].map(([k, v]) => `${k}=${v}`)].filter(Boolean);
    if (cookies.length && !opts.noCookie) headers.cookie = cookies.join("; ");
    if (opts.bearer) headers.authorization = `Bearer ${opts.bearer}`;
    Object.assign(headers, opts.headers ?? {});
    const r = await fetch(this.base + url, {
      method,
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      redirect: opts.manual ? "manual" : "follow",
    });
    for (const set of r.headers.getSetCookie()) {
      const m = /^([^=]+)=([^;]*)/.exec(set);
      if (!m) continue;
      if (m[1] === "sophub_session") this.cookie = m[2] ? `sophub_session=${m[2]}` : "";
      else if (m[2]) this.jar.set(m[1], m[2]);
      else this.jar.delete(m[1]);
    }
    const text = await r.text();
    let json: any;
    try {
      json = JSON.parse(text);
    } catch {
      /* not json */
    }
    return { status: r.status, json, text, headers: r.headers, location: r.headers.get("location") ?? "" };
  }
}

/** Claims an account with a setup code from the server log and signs the client in. */
export async function claim(server: Server, client: Client, username: string, password: string) {
  const code = await server.nextCode(0);
  const r = await client.req("POST", "/auth/setup", { body: { username, code, password, repeat: password } });
  if (r.status !== 200) throw new Error(`claim failed: ${r.status} ${r.text}`);
  return r;
}
