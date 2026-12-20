// Sign-in routes (AoN Sign-In Spec 2.0.1). The rules and shared state live in ../services/signin.ts, the
// second step in ../services/secondStep.ts and single sign-on in ../services/sso.ts.
import { Router, type NextFunction, type Response } from "express";
import { z } from "zod";
import { pool } from "../db/pool.js";
import {
  signin,
  setup,
  limiter,
  limitKey,
  unclaimedCount,
  ensureSetupCode,
  clientOf,
  findUser,
  publicUser,
  getSetting,
  setSetting,
  startSession,
  endSession,
  endOtherSessions,
  createApiToken,
  requireAuth,
  requireSession,
  requireAdmin,
  logSignin,
  USERNAME_RE,
  loginOf,
  userById,
  type AuthedRequest,
  type UserRow,
} from "../services/signin.js";
import * as second from "../services/secondStep.js";
import * as sso from "../services/sso.js";

const { checkPolicy, hashPassword, verify, verifyDummy, SetupBusyError, StepBusyError, StepEndedError, PendingFullError } = signin;

export const authRouter = Router();

// While an account waits for its setup code, every sign-in request re-reads that state from the
// database and makes a code if none is waiting (S-SETUP-7).
authRouter.use(async (_req, _res, next: NextFunction) => {
  await ensureSetupCode();
  next();
});

/** The message for a refused new password (S-PASS-4), or null when it is allowed. */
function policyError(pw: unknown): string | null {
  if (typeof pw !== "string" || pw === "") return "password required";
  const err = checkPolicy(pw);
  return err ? `password: ${err.message}` : null;
}

class HttpError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

/** The login name the client sent: `username`, or `email` from older clients (the extension before 1.1). */
function loginName(body: any): string {
  const v = body?.username ?? body?.email;
  return typeof v === "string" ? v.trim() : "";
}

/**
 * Checks a username or email and password with the rate limit (S-RATE-*), the dummy hash for unknown
 * users and single sign-on accounts (S-PASS-5) and the re-hash of older hashes (S-PASS-3). Answers the
 * same for every failure. Does not clear the limiter: the caller does, after the second step if the
 * account has one (S-2FA-5). The limiter key uses the account's own name (its username, else its email),
 * so typing the username or the email counts toward one counter, at the password and at the code.
 */
async function checkPassword(req: AuthedRequest, res: Response, event: string): Promise<{ user: UserRow; key: string } | undefined> {
  const login = loginName(req.body);
  const password = req.body?.password;
  if (!login || typeof password !== "string" || !password) {
    res.status(400).json({ error: "username and password required" });
    return undefined;
  }
  const { client } = clientOf(req);
  const user = await findUser(login);
  const key = limitKey(client, user ? loginOf(user) : login);
  if (limiter.blocked(key)) {
    logSignin(`${event} refused`, login, client, "rate-limited");
    res.status(429).json({ error: "Too many failed sign-ins. Try again in 15 minutes." });
    return undefined;
  }
  let result = { ok: false, needsRehash: false };
  if (user && user.password_hash && user.source !== "sso") result = await verify(password, user.password_hash);
  else await verifyDummy(password);
  if (!result.ok) {
    limiter.fail(key);
    const why = !user ? "unknown user" : user.source === "sso" ? "single sign-on account" : user.password_hash ? "wrong password" : "no password yet";
    logSignin(`${event} failed`, login, client, why);
    res.status(401).json({ error: "Wrong username or password." }); // S-RATE-3: same answer for every case
    return undefined;
  }
  if (result.needsRehash) {
    await pool.query("UPDATE users SET password_hash = $1 WHERE id = $2 AND password_hash = $3", [
      await hashPassword(password),
      user!.id,
      user!.password_hash,
    ]);
  }
  return { user: user!, key };
}

// What the sign-in page needs to know. Never includes the setup code or a username (S-SETUP-3, S-RATE-3).
// first_run: no account has a password yet (a new install), so the page opens on the setup form.
authRouter.get("/status", async (req, res) => {
  const withPassword = await pool.query("SELECT COUNT(*)::int AS n FROM users WHERE password_hash <> ''");
  res.json({
    first_run: withPassword.rows[0].n === 0,
    setup_pending: (await unclaimedCount()) > 0,
    setup_local: clientOf(req).local,
    registration_enabled: (await getSetting("registration_enabled", false)) === true,
    sso_enabled: sso.enabled(),
  });
});

const registerSchema = z.object({
  email: z.string().email(),
  username: z.string().regex(USERNAME_RE, "3-64 letters, digits, dots, dashes or underscores").optional(),
  password: z.string(),
  name: z.string().min(1),
  workspaceName: z.string().min(1).default("My Workspace"),
});

// Self-registration is off unless an admin turns it on (S-ACCT-4). Every new account gets its own workspace.
authRouter.post("/register", async (req, res) => {
  if ((await getSetting("registration_enabled", false)) !== true) {
    return res.status(403).json({ error: "Registration is turned off on this server. Ask its admin." });
  }
  const parsed = registerSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.flatten() });
  const { email, username, password, name, workspaceName } = parsed.data;
  const bad = policyError(password);
  if (bad) return res.status(400).json({ error: bad });

  const taken = await pool.query("SELECT 1 FROM users WHERE lower(email) = lower($1) OR lower(username) = lower($2)", [
    email,
    username ?? "",
  ]);
  if (taken.rowCount) return res.status(409).json({ error: "That email or username is already registered" });

  const passwordHash = await hashPassword(password);
  const client = await pool.connect();
  let user;
  let workspace;
  try {
    await client.query("BEGIN");
    user = (
      await client.query(
        "INSERT INTO users (email, username, password_hash, name) VALUES ($1, $2, $3, $4) RETURNING id, username, email, name, role",
        [email, username ?? null, passwordHash, name]
      )
    ).rows[0];
    workspace = (await client.query("INSERT INTO workspaces (name, owner_id) VALUES ($1, $2) RETURNING id, name", [workspaceName, user.id]))
      .rows[0];
    await client.query("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'admin')", [workspace.id, user.id]);
    await client.query("COMMIT");
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  } finally {
    client.release();
  }
  await startSession(req, res, user.id);
  logSignin("registered", username ?? email, clientOf(req).client);
  res.status(201).json({ user: publicUser(user), workspace });
});

authRouter.post("/login", async (req: AuthedRequest, res) => {
  const checked = await checkPassword(req, res, "sign-in");
  if (!checked) return;
  const { user, key } = checked;
  const { client } = clientOf(req);
  // S-2FA-5: with the second step on, a right password makes no session yet but a pending step (5 minutes,
  // token in an HttpOnly cookie). The right password counts as a try and the counter is cleared only after
  // a right code, so knowing the password does not give unlimited code guesses.
  if (second.isOn(user)) {
    limiter.fail(key);
    try {
      second.beginStep(req, res, user);
    } catch (err) {
      if (err instanceof PendingFullError) return res.status(503).json({ error: "Too many sign-ins are waiting. Try again in a few minutes." });
      throw err;
    }
    logSignin("sign-in password ok, waiting for the second step", loginOf(user), client);
    return res.json({ second_step: true });
  }
  limiter.success(key);
  logSignin("sign-in ok", loginOf(user), client);
  await startSession(req, res, user.id);
  res.json({ user: publicUser(user) });
});

// The second step of a sign-in that waits for one (S-2FA-5): an authenticator code or a backup code. The
// pending step's token is in the sophub_2fa cookie. A wrong code counts toward the limiter for this client
// address and the account's name; after 5 wrong codes (or 5 minutes) the password is needed again. A right
// code clears the counter and makes the session.
authRouter.post("/login/code", async (req: AuthedRequest, res) => {
  const token = second.stepToken(req);
  const pending = second.parsePending(second.steps.peek(token));
  const { client } = clientOf(req);
  const ended = (msg: string) => {
    second.endStepCookie(req, res);
    return res.status(401).json({ error: msg, step_ended: true });
  };
  if (!pending) return ended("That sign-in has ended. Enter your password again.");
  const user = await userById(pending.id);
  if (!user || !second.isOn(user)) {
    second.steps.end(token);
    return ended("That sign-in has ended. Enter your password again.");
  }
  const name = loginOf(user);
  const key = limitKey(client, name);
  if (limiter.blocked(key)) {
    logSignin("second step refused", name, client, "rate-limited");
    return res.status(429).json({ error: "Too many failed tries. Try again in 15 minutes." });
  }
  const code = req.body?.code;
  let used: second.CodeKind | null = null;
  let result;
  try {
    result = await second.steps.check(token, async (who: string) => {
      const p = second.parsePending(who);
      used = p && typeof code === "string" ? await second.checkCode(p.id, code) : null;
      return used !== null;
    });
  } catch (err) {
    if (err instanceof StepBusyError) return res.status(409).json({ error: "That code is being checked. Try again in a moment." });
    if (err instanceof StepEndedError) return ended("That sign-in has ended. Enter your password again.");
    throw err;
  }
  if (!result.ok) {
    limiter.fail(key);
    logSignin("second step failed", name, client, "wrong code");
    if (second.steps.peek(token) === null) return ended("Too many wrong codes. Enter your password again.");
    return res.status(401).json({ error: "That code is not right." });
  }
  limiter.success(key);
  second.endStepCookie(req, res);
  await startSession(req, res, user.id, pending.kind);
  if (used === "backup code") logSignin("backup code used", name, client);
  logSignin(`sign-in ok (second step: ${used})`, name, client);
  res.json({ user: publicUser(user) });
});

// First login (S-SETUP-*): an account with no password is claimed with the setup code from the log,
// only from the local network (S-SETUP-6). The code is used up only when the new password is saved
// (S-SETUP-9): a too-short password or a repeat that does not match keeps the code valid.
authRouter.post("/setup", async (req: AuthedRequest, res) => {
  const login = loginName(req.body);
  const { code, password, repeat } = req.body ?? {};
  if ((await unclaimedCount()) === 0) return res.status(404).json({ error: "No account is waiting for a setup code." });
  const { client, local } = clientOf(req);
  if (!local) {
    logSignin("setup refused", login, client, "not local");
    return res.status(403).json({ error: "Setup is only possible from the local network." });
  }
  if (!login || typeof code !== "string" || !code) return res.status(400).json({ error: "username and setup code required" });
  const key = limitKey(client, login);
  if (limiter.blocked(key)) {
    logSignin("setup refused", login, client, "rate-limited");
    return res.status(429).json({ error: "Too many failed tries. Try again in 15 minutes." });
  }
  const found = await findUser(login);
  const user = found && found.password_hash === "" ? found : undefined;
  if (!user) {
    limiter.fail(key);
    logSignin("setup failed", login, client, "no such account waiting");
    return res.status(401).json({ error: "Wrong username or setup code." });
  }
  let claimed: boolean;
  try {
    claimed = await setup.use(code, async () => {
      const bad = policyError(password);
      if (bad) throw new HttpError(400, bad);
      if (password !== repeat) throw new HttpError(400, "the two passwords do not match");
      const hash = await hashPassword(password);
      const r = await pool.query("UPDATE users SET password_hash = $1 WHERE id = $2 AND password_hash = ''", [hash, user.id]);
      if (r.rowCount !== 1) throw new HttpError(409, "this account was claimed already");
      await pool.query("DELETE FROM sessions WHERE user_id = $1", [user.id]);
    });
  } catch (err) {
    // Not a wrong try: the code stays valid and the limiter does not count it.
    if (err instanceof SetupBusyError) return res.status(409).json({ error: "Another setup is running. Try again in a moment." });
    if (err instanceof HttpError) return res.status(err.status).json({ error: err.message });
    throw err;
  }
  if (!claimed) {
    limiter.fail(key);
    logSignin("setup failed", login, client, "wrong code");
    return res.status(401).json({ error: "Wrong username or setup code." });
  }
  limiter.success(key);
  await startSession(req, res, user.id);
  logSignin("setup ok", user.username ?? user.email, client);
  res.json({ user: publicUser(user) });
});

authRouter.post("/logout", async (req: AuthedRequest, res) => {
  await endSession(req, res);
  res.status(204).end();
});

authRouter.get("/me", requireAuth, requireSession, async (req: AuthedRequest, res) => {
  const user = await userById(req.userId!);
  if (!user) return res.status(401).json({ error: "Not signed in" });
  res.json({
    user: publicUser(user),
    security: {
      source: user.source,
      session_kind: req.sessionKind,
      totp: second.isOn(user),
      backup_codes_left: second.backupCodesLeft(user),
      sso_bound: Boolean(user.oidc_key),
      sso_enabled: sso.enabled(),
    },
  });
});

// S-SESS-4: a password change ends every other session of the user. Extension tokens stay
// (they are listed in Settings and can be revoked there).
authRouter.post("/change-password", requireAuth, requireSession, async (req: AuthedRequest, res) => {
  const { currentPassword, newPassword, repeat } = req.body ?? {};
  const bad = policyError(newPassword);
  if (bad) return res.status(400).json({ error: `new ${bad}` });
  if (repeat !== undefined && repeat !== newPassword) return res.status(400).json({ error: "the two new passwords do not match" });
  const r = await pool.query("SELECT password_hash, source FROM users WHERE id = $1", [req.userId]);
  if (r.rows[0]?.source === "sso") return res.status(400).json({ error: "This account signs in with single sign-on and has no password here." });
  if (!r.rowCount || !(await verify(String(currentPassword ?? ""), r.rows[0].password_hash)).ok) {
    return res.status(401).json({ error: "current password incorrect" });
  }
  await pool.query("UPDATE users SET password_hash = $1 WHERE id = $2", [await hashPassword(newPassword), req.userId]);
  await endOtherSessions(req.userId!, req.sessionHash);
  logSignin("password changed", req.userId, clientOf(req).client);
  res.status(204).end();
});

// ---- Extension tokens (S-TOK-1) ---------------------------------------------------------------

// The capture extension signs in here and gets an sh_ token that can only upload captures. An account with
// the second step on sends its code in the same request ("code"): a right password with a missing or wrong
// code counts as a failed try (S-2FA-5) and gives no token.
authRouter.post("/extension-token", async (req: AuthedRequest, res) => {
  const checked = await checkPassword(req, res, "extension sign-in");
  if (!checked) return;
  const { user, key } = checked;
  const { client } = clientOf(req);
  if (second.isOn(user)) {
    const code = req.body?.code;
    const used = typeof code === "string" && code.trim() ? await second.checkCode(user.id, code) : null;
    if (!used) {
      limiter.fail(key);
      logSignin("extension sign-in failed", loginOf(user), client, code ? "wrong code" : "code missing");
      return res.status(401).json({ error: "This account has a second step: enter the code from your authenticator app.", second_step: true });
    }
    if (used === "backup code") logSignin("backup code used", loginOf(user), client);
  }
  limiter.success(key);
  logSignin("extension sign-in ok", loginOf(user), client);
  const raw = typeof req.body?.name === "string" ? req.body.name.trim().slice(0, 80) : "";
  const token = await createApiToken(user.id, raw || "Browser extension");
  res.status(201).json({ token, user: publicUser(user) });
});

// The extension's "Log out": the token revokes itself.
authRouter.delete("/extension-token", requireAuth, async (req: AuthedRequest, res) => {
  if (req.authKind !== "token") return res.status(400).json({ error: "send the token as Authorization: Bearer" });
  await pool.query("DELETE FROM api_tokens WHERE id = $1", [req.tokenId]);
  res.status(204).end();
});

authRouter.get("/tokens", requireAuth, requireSession, async (req: AuthedRequest, res) => {
  const r = await pool.query(
    "SELECT id, name, created_at, last_used_at FROM api_tokens WHERE user_id = $1 ORDER BY created_at DESC",
    [req.userId]
  );
  res.json({ tokens: r.rows });
});

authRouter.delete("/tokens/:id", requireAuth, requireSession, async (req: AuthedRequest, res) => {
  const id = z.string().uuid().safeParse(req.params.id);
  if (!id.success) return res.status(404).json({ error: "Token not found" });
  const r = await pool.query("DELETE FROM api_tokens WHERE id = $1 AND user_id = $2", [id.data, req.userId]);
  if (!r.rowCount) return res.status(404).json({ error: "Token not found" });
  res.status(204).end();
});

// ---- Server settings (admin) ------------------------------------------------------------------

authRouter.get("/settings", requireAuth, requireAdmin, async (_req, res) => {
  res.json({
    registration_enabled: (await getSetting("registration_enabled", false)) === true,
    sso_create_accounts: (await getSetting("sso_create_accounts", false)) === true,
  });
});

// registration_enabled: self-registration (S-ACCT-4). sso_create_accounts: a single sign-on for which no
// account exists makes a member account (S-OIDC-8, off by default).
authRouter.put("/settings", requireAuth, requireAdmin, async (req: AuthedRequest, res) => {
  const parsed = z
    .object({ registration_enabled: z.boolean().optional(), sso_create_accounts: z.boolean().optional() })
    .safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.flatten() });
  const { client } = clientOf(req);
  if (parsed.data.registration_enabled !== undefined) {
    await setSetting("registration_enabled", parsed.data.registration_enabled);
    logSignin(`registration ${parsed.data.registration_enabled ? "turned on" : "turned off"}`, req.userId, client);
  }
  if (parsed.data.sso_create_accounts !== undefined) {
    await setSetting("sso_create_accounts", parsed.data.sso_create_accounts);
    logSignin(`accounts from single sign-on ${parsed.data.sso_create_accounts ? "turned on" : "turned off"}`, req.userId, client);
  }
  res.json({
    registration_enabled: (await getSetting("registration_enabled", false)) === true,
    sso_create_accounts: (await getSetting("sso_create_accounts", false)) === true,
  });
});
