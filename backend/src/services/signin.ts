// SOP-Hub's use of the AoN Sign-In Spec 2.0.1 (vendored module in ../lib/aon-signin; the rules are in
// that repo's SPEC.md). Everything about who is signed in lives here: trusted proxies, the first-login
// setup code, the sign-in rate limit, browser sessions, extension tokens and the cross-site write check.
// The second step is in secondStep.ts and single sign-on in sso.ts.
// Rule IDs (S-...) point at the spec.

import type { NextFunction, Request, Response } from "express";
import {
  Proxies,
  SetupCode,
  Limiter,
  limitKey,
  fromNode,
  newToken,
  hashToken,
  sessionCookie,
  SESSION_MAX_AGE,
} from "../lib/aon-signin/index.js";
import { pool } from "../db/pool.js";

export * as signin from "../lib/aon-signin/index.js";
export { limitKey };

// S-NET-1: TRUSTED_PROXIES, empty by default. Forwarding headers from any other peer are ignored, so
// cloudflared on the Unraid host (connecting from 127.0.0.1 or 172.17.x) never makes a request local.
const parsed = Proxies.parse(process.env.TRUSTED_PROXIES);
export const proxies = parsed.proxies;
if (parsed.bad.length) console.log(`SOP-Hub: TRUSTED_PROXIES entries ignored (not an IP or CIDR): ${parsed.bad.join(", ")}`);

// Extra full origins that may write with the session cookie (S-CSRF-1, S-CSRF-4).
export const corsOrigins = String(process.env.CORS_ORIGINS ?? "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

/** Usernames: letters, digits, dot, dash, underscore. Never an "@", so a username never looks like an email. */
export const USERNAME_RE = /^[A-Za-z0-9._-]{3,64}$/;

/** S-ACCT-1: the first account's username. */
export function authUsername(env: NodeJS.ProcessEnv = process.env): string {
  const name = (env.AUTH_USERNAME ?? "").trim() || "aon0829";
  if (!USERNAME_RE.test(name)) throw new Error(`AUTH_USERNAME "${name}" is not a valid username (3-64 of A-Z a-z 0-9 . _ -)`);
  return name;
}

// S-SETUP-2..9: one code per run, printed only to the log. No method returns it (S-SETUP-8).
export const setup = new SetupCode(
  (code: string) => {
    console.log(
      `SOP-Hub: first login setup code ${code} (use it on the sign-in page, "Set a password with a setup code", from your local network; it works once)`
    );
  },
  { start: false }
);

// S-RATE-1: sign-in and setup failures, per client address and username.
export const limiter = new Limiter();

/** Accounts with no password yet. Read from the database every time, never cached (S-SETUP-7). */
export async function unclaimedCount(): Promise<number> {
  const r = await pool.query("SELECT COUNT(*)::int AS n FROM users WHERE password_hash = ''");
  return r.rows[0].n;
}

/**
 * Makes and logs a new setup code when an account waits for one and no code is waiting. Called at
 * start, by /health (the Docker health check, every 30 s) and on every /auth request, so a
 * reset-password run from another process shows a new code in this server's log.
 */
export async function ensureSetupCode(): Promise<void> {
  if ((await unclaimedCount()) > 0) setup.ensure();
}

/**
 * Runs once at start.
 * - New install (no users): makes the first account AUTH_USERNAME as admin, with no email and no
 *   password, plus its workspace. It is claimed with the setup code from the log.
 * - Existing install: makes no account. If no user has the admin role (SOP-Hub before 1.1 never set
 *   it), the oldest user becomes admin, so at least one admin exists (S-ACCT-3).
 */
export async function bootstrapAccounts(): Promise<void> {
  const username = authUsername();
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE");
    const count = (await client.query("SELECT COUNT(*)::int AS n FROM users")).rows[0].n;
    if (count === 0) {
      const u = await client.query(
        "INSERT INTO users (username, email, password_hash, name, role) VALUES ($1, NULL, '', $1, 'admin') RETURNING id",
        [username]
      );
      const ws = await client.query("INSERT INTO workspaces (name, owner_id) VALUES ('My Workspace', $1) RETURNING id", [u.rows[0].id]);
      await client.query("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'admin')", [
        ws.rows[0].id,
        u.rows[0].id,
      ]);
      console.log(`SOP-Hub: created the first account "${username}" (no password yet).`);
    } else {
      const promoted = await client.query(
        `UPDATE users SET role = 'admin'
          WHERE id = (SELECT id FROM users ORDER BY created_at, id LIMIT 1)
            AND NOT EXISTS (SELECT 1 FROM users WHERE role = 'admin')
          RETURNING COALESCE(username, email) AS login`
      );
      if (promoted.rowCount) console.log(`SOP-Hub: no admin account found; "${promoted.rows[0].login}" (the oldest account) is now admin.`);
    }
    await client.query("COMMIT");
  } catch (err) {
    await client.query("ROLLBACK").catch(() => undefined);
    throw err;
  } finally {
    client.release();
  }
}

export interface UserRow {
  id: string;
  username: string | null;
  email: string | null;
  name: string;
  role: string;
  password_hash: string;
  totp_secret: string | null;
  backup_codes: string | null;
  oidc_key: string | null;
  source: string;
}

export const USER_COLS = "id, username, email, name, role, password_hash, totp_secret, backup_codes, oidc_key, source";

/** The name an account signs in with and is counted under in the limiter: its username, else its email. */
export function loginOf(u: Pick<UserRow, "username" | "email">): string {
  return u.username ?? u.email ?? "";
}

export async function userById(id: string): Promise<UserRow | undefined> {
  const r = await pool.query(`SELECT ${USER_COLS} FROM users WHERE id = $1`, [id]);
  return r.rows[0];
}

/** Finds an account by username or email (case-insensitive; an exact match wins). */
export async function findUser(login: string): Promise<UserRow | undefined> {
  const r = await pool.query(
    `SELECT ${USER_COLS} FROM users
      WHERE lower(username) = lower($1) OR lower(email) = lower($1)
      ORDER BY (username = $1 OR email = $1) IS TRUE DESC, created_at
      LIMIT 1`,
    [login]
  );
  return r.rows[0];
}

/** The first account (S-ACCT-1): AUTH_USERNAME if it exists, else the oldest admin. */
export async function firstAccount(): Promise<UserRow | undefined> {
  const byName = await pool.query(`SELECT ${USER_COLS} FROM users WHERE lower(username) = lower($1)`, [authUsername()]);
  if (byName.rows[0]) return byName.rows[0];
  const admin = await pool.query(`SELECT ${USER_COLS} FROM users WHERE role = 'admin' ORDER BY created_at, id LIMIT 1`);
  return admin.rows[0];
}

/** What the API shows of an account. */
export function publicUser(u: Pick<UserRow, "id" | "username" | "email" | "name" | "role">) {
  return { id: u.id, username: u.username, email: u.email, name: u.name, role: u.role };
}

// Request facts from the socket, never from req.ip (Express "trust proxy" stays off).
export function clientOf(req: Request) {
  return proxies.clientOf(fromNode(req));
}

export function isHttps(req: Request) {
  return proxies.isHttps(fromNode(req));
}

// ---- Settings (S-ACCT-4) ----------------------------------------------------------------------

export async function getSetting<T>(key: string, fallback: T): Promise<T> {
  const r = await pool.query("SELECT value FROM app_settings WHERE key = $1", [key]);
  return r.rowCount ? (r.rows[0].value as T) : fallback;
}

export async function setSetting(key: string, value: unknown): Promise<void> {
  await pool.query(
    "INSERT INTO app_settings (key, value) VALUES ($1, $2::jsonb) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
    [key, JSON.stringify(value)]
  );
}

// ---- Browser sessions (S-SESS-*) --------------------------------------------------------------

export const COOKIE = "sophub_session";

export function readCookie(req: Request, name: string = COOKIE): string {
  const header = req.headers.cookie ?? "";
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return "";
}

/** Adds a cookie to the answer (HttpOnly, SameSite=Lax, Secure over HTTPS); maxAge 0 removes it. */
export function setCookie(req: Request, res: Response, name: string, value: string, maxAge: number): void {
  res.append("Set-Cookie", sessionCookie(name, value, isHttps(req), maxAge));
}

/**
 * A new random token at every sign-in (S-SESS-5); only its SHA-256 is stored (S-SESS-3). kind says how the
 * sign-in was made: "password" (with or without the second step) or "sso".
 */
export async function startSession(req: Request, res: Response, userId: string, kind: "password" | "sso" = "password"): Promise<string> {
  const token = newToken();
  const h = hashToken(token);
  await pool.query("DELETE FROM sessions WHERE expires_at <= now()");
  await pool.query(
    "INSERT INTO sessions (token_hash, user_id, expires_at, kind) VALUES ($1, $2, now() + make_interval(secs => $3), $4)",
    [h, userId, SESSION_MAX_AGE, kind]
  );
  setCookie(req, res, COOKIE, token, SESSION_MAX_AGE);
  return h;
}

export async function endSession(req: AuthedRequest, res: Response): Promise<void> {
  const token = readCookie(req);
  if (token) await pool.query("DELETE FROM sessions WHERE token_hash = $1", [hashToken(token)]);
  setCookie(req, res, COOKIE, "", 0);
}

/** S-SESS-4: a password change ends every other session of that user. */
export async function endOtherSessions(userId: string, keepHash: string | undefined): Promise<void> {
  await pool.query("DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2", [userId, keepHash ?? ""]);
}

// ---- Extension tokens (S-TOK-1) ---------------------------------------------------------------

export const TOKEN_PREFIX = "sh_";

/** Routes an extension token may use (method, path). Everything else needs a browser session. */
const TOKEN_ROUTES = new Set(["GET /workspaces", "POST /capture/batch", "DELETE /auth/extension-token"]);

export async function createApiToken(userId: string, name: string): Promise<string> {
  const token = newToken(TOKEN_PREFIX);
  await pool.query("INSERT INTO api_tokens (user_id, name, token_hash) VALUES ($1, $2, $3)", [userId, name, hashToken(token)]);
  return token;
}

// ---- Middleware -------------------------------------------------------------------------------

export interface AuthedRequest extends Request {
  userId?: string;
  userRole?: string;
  authKind?: "session" | "token";
  sessionHash?: string;
  /** How the browser session was made (S-OIDC-8: binding single sign-on needs a password session). */
  sessionKind?: "password" | "sso";
  tokenId?: string;
}

function bearer(req: Request): string {
  const h = req.headers.authorization ?? "";
  return h.startsWith("Bearer ") ? h.slice(7).trim() : "";
}

/**
 * Signs the request in from the session cookie, or from an extension token (Authorization: Bearer
 * sh_...) on the routes in TOKEN_ROUTES only. Answers 401 otherwise.
 */
export async function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const tok = bearer(req);
  if (tok) {
    if (!tok.startsWith(TOKEN_PREFIX)) return res.status(401).json({ error: "Invalid or expired token" });
    const r = await pool.query(
      `UPDATE api_tokens t SET last_used_at = now() FROM users u
        WHERE t.token_hash = $1 AND u.id = t.user_id AND u.password_hash <> ''
        RETURNING t.id, t.user_id, u.role`,
      [hashToken(tok)]
    );
    if (!r.rowCount) return res.status(401).json({ error: "Invalid or expired token" });
    const route = `${req.method} ${req.baseUrl}${req.path === "/" ? "" : req.path}`;
    if (!TOKEN_ROUTES.has(route)) return res.status(403).json({ error: "This token can only upload captures. Sign in in the browser." });
    req.userId = r.rows[0].user_id;
    req.userRole = r.rows[0].role;
    req.authKind = "token";
    req.tokenId = r.rows[0].id;
    return next();
  }
  const cookie = readCookie(req);
  if (!cookie) return res.status(401).json({ error: "Not signed in" });
  const h = hashToken(cookie);
  const r = await pool.query(
    `SELECT s.user_id, s.kind, u.role FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = $1 AND s.expires_at > now() AND u.password_hash <> ''`,
    [h]
  );
  if (!r.rowCount) return res.status(401).json({ error: "Not signed in" });
  req.userId = r.rows[0].user_id;
  req.userRole = r.rows[0].role;
  req.authKind = "session";
  req.sessionHash = h;
  req.sessionKind = r.rows[0].kind === "sso" ? "sso" : "password";
  next();
}

export function requireSession(req: AuthedRequest, res: Response, next: NextFunction) {
  if (req.authKind !== "session") return res.status(403).json({ error: "Sign in in the browser for this." });
  next();
}

export function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction) {
  if (req.authKind !== "session" || req.userRole !== "admin") return res.status(403).json({ error: "Admins only" });
  next();
}

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

/**
 * S-CSRF-1, 2, 4, 6 on every write. Same-origin browser requests pass on Origin / Sec-Fetch-Site;
 * scripts that send neither must send JSON or X-AoN-Request: 1. Requests with a bearer token skip it
 * (S-CSRF-3: a page on another site cannot add an Authorization header without a CORS preflight), and
 * so does the extension's token request, which sets no cookie and comes from a chrome-extension:// page.
 */
export function writeGuard(req: Request, res: Response, next: NextFunction) {
  if (SAFE_METHODS.has(req.method)) return next();
  if (bearer(req)) return next();
  if (req.method === "POST" && req.path === "/auth/extension-token") return next();
  if (proxies.checkWrite(fromNode(req), corsOrigins)) return next();
  res.status(403).json({ error: "cross-origin request refused" });
}

/**
 * S-CSRF-6: pages that post send Referrer-Policy: same-origin, never no-referrer. A browser sends no
 * Sec-Fetch-Site on a plain-HTTP LAN address, so the write check relies on Origin; with no-referrer
 * the browser would send "Origin: null" and SOP-Hub's own writes would be refused.
 */
export function referrerPolicy(_req: Request, res: Response, next: NextFunction) {
  res.setHeader("Referrer-Policy", "same-origin");
  next();
}

/** S-LOG-1: sign-in results with time, username, client address and reason. Never passwords or codes. */
export function logSignin(event: string, username: unknown, client: string, reason?: string) {
  const extra = reason ? ` reason=${reason}` : "";
  console.log(
    `SOP-Hub: ${new Date().toISOString()} ${event} user=${JSON.stringify(String(username ?? "").slice(0, 64))} client=${client}${extra}`
  );
}
