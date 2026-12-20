// Single sign-on routes (AoN Sign-In Spec 2.0.1, S-OIDC-1 to S-OIDC-10), mounted at /auth/oidc. Every
// route answers 404 while single sign-on is not set up (OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_REDIRECT_URL).
// Start and callback count toward the sign-in limiter under the client address and "(single sign-on)", and
// are logged like a password sign-in, by kind only: never a code, state, nonce or token (S-LOG-1).
import { Router, type NextFunction, type Request, type Response } from "express";
import { pool } from "../db/pool.js";
import {
  signin,
  limiter,
  limitKey,
  clientOf,
  readCookie,
  setCookie,
  startSession,
  logSignin,
  requireAuth,
  userById,
  loginOf,
  COOKIE,
  type AuthedRequest,
  type UserRow,
} from "../services/signin.js";
import { hashToken } from "../lib/aon-signin/index.js";
import * as second from "../services/secondStep.js";
import * as sso from "../services/sso.js";

const { OIDCError, OIDC_STATE_TTL, SSO_LIMIT_NAME, ssoNeedsSecondStep, PendingFullError } = signin;

export const ssoRouter = Router();

ssoRouter.use((_req: Request, res: Response, next: NextFunction) => {
  if (!sso.enabled()) return res.status(404).json({ error: "Single sign-on is not set up." });
  next();
});

const SHOWN: Record<string, string> = {
  provider: "The provider turned the sign-in down.",
  state: "That sign-in took too long or was not started here. Try again.",
  binding: "That sign-in was started in another browser. Try again here.",
};

// Back to the sign-in page with a plain message (never a detail of the failure).
function toLogin(res: Response, message: string) {
  res.redirect(302, `/login?sso_error=${encodeURIComponent(message)}`);
}

function toSettings(res: Response, message: string) {
  res.redirect(302, `/settings?sso_link=${encodeURIComponent(message)}`);
}

/** The account of the browser session making this request, if any (the callback is a plain GET). */
async function sessionUserId(req: Request): Promise<string | undefined> {
  const cookie = readCookie(req, COOKIE);
  if (!cookie) return undefined;
  const r = await pool.query("SELECT user_id FROM sessions WHERE token_hash = $1 AND expires_at > now()", [hashToken(cookie)]);
  return r.rows[0]?.user_id;
}

// Sends the browser to the provider, with the binding cookie that ties the answer to this browser (S-OIDC-3).
ssoRouter.get("/start", async (req, res) => {
  const { client } = clientOf(req);
  const key = limitKey(client, SSO_LIMIT_NAME);
  if (limiter.blocked(key)) return toLogin(res, "Too many failed sign-ins. Try again in 15 minutes.");
  let begun;
  try {
    begun = (await sso.getProvider()).oidc.start();
  } catch (err: any) {
    if (!(err instanceof OIDCError)) throw err;
    limiter.fail(key);
    logSignin("single sign-on could not start", SSO_LIMIT_NAME, client, err.kind);
    return toLogin(res, "Single sign-on is not available right now.");
  }
  setCookie(req, res, sso.BINDING_COOKIE, begun.binding, OIDC_STATE_TTL);
  res.redirect(302, begun.url);
});

// The provider's answer: a sign-in (S-OIDC-4 to S-OIDC-8, S-OIDC-10) or a hand-bind round-trip (S-OIDC-8).
ssoRouter.get("/callback", async (req, res) => {
  const { client } = clientOf(req);
  const key = limitKey(client, SSO_LIMIT_NAME);
  const binding = readCookie(req, sso.BINDING_COOKIE);
  setCookie(req, res, sso.BINDING_COOKIE, "", 0);
  if (limiter.blocked(key)) return toLogin(res, "Too many failed sign-ins. Try again in 15 minutes.");
  let cb;
  let claims;
  try {
    ({ cb, claims } = await sso.finish(req.query as Record<string, unknown>, binding));
  } catch (err: any) {
    if (!(err instanceof OIDCError)) throw err;
    limiter.fail(key);
    logSignin("single sign-on failed", SSO_LIMIT_NAME, client, err.kind);
    return toLogin(res, SHOWN[err.kind] || "Single sign-on failed. Try again.");
  }

  if (cb.link) {
    // Hand bind: only for the session that started it; makes no session and changes none.
    const why = await sso.bindByHand(cb.link, await sessionUserId(req), claims);
    const user = await userById(cb.link).catch(() => undefined);
    const name = user ? loginOf(user) : cb.link;
    if (why) {
      limiter.fail(key);
      logSignin("single sign-on bind refused", name, client, why);
      return toSettings(res, `Single sign-on was not linked: ${why}.`);
    }
    limiter.success(key);
    logSignin("single sign-on bound by hand", name, client);
    return toSettings(res, "Single sign-on is linked to this account.");
  }

  const found = await sso.accountFor(claims);
  if ("refused" in found) {
    limiter.fail(key);
    logSignin("single sign-on refused", String(claims.claims.preferred_username ?? ""), client, found.refused);
    return toLogin(res, "There is no SOP-Hub account for that sign-in. Ask the admin.");
  }
  const user = found.user;
  const name = loginOf(user);
  if (user.role === "admin" && ssoNeedsSecondStep(true, sso.config().providerTwoFactor)) {
    // Only a hand-bound admin gets here (S-OIDC-8). SOP-Hub's own second step still runs, unless the provider
    // is known to ask for its second factor (OIDC_PROVIDER_2FA).
    if (!second.isOn(user)) {
      limiter.fail(key);
      logSignin("single sign-on refused", name, client, "admin without the second step");
      return toLogin(res, "Turn on the second step for this account, or sign in with the password.");
    }
    const adminKey = limitKey(client, name);
    if (limiter.blocked(adminKey)) return toLogin(res, "Too many failed sign-ins. Try again in 15 minutes.");
    try {
      second.beginStep(req, res, user, "sso");
    } catch (err) {
      if (err instanceof PendingFullError) return toLogin(res, "Too many sign-ins are waiting. Try again in a few minutes.");
      throw err;
    }
    limiter.fail(adminKey); // counted like the password step (S-2FA-5)
    limiter.success(key);
    logSignin("single sign-on ok, waiting for the second step", name, client);
    return res.redirect(302, "/login?second_step=1");
  }
  limiter.success(key);
  await startSession(req, res, user.id, "sso");
  logSignin("single sign-on ok", name, client);
  res.redirect(302, "/");
});

// The signed-in admin of a password session (S-OIDC-8: never an SSO session).
async function passwordAdmin(req: AuthedRequest, res: Response): Promise<UserRow | null> {
  if (req.authKind !== "session") {
    res.status(403).json({ error: "Sign in in the browser for this." });
    return null;
  }
  const user = await userById(req.userId!);
  if (!user || user.role !== "admin") {
    res.status(403).json({ error: "Only an admin account binds single sign-on by hand." });
    return null;
  }
  if (req.sessionKind !== "password") {
    res.status(403).json({ error: "Sign in with your password (not single sign-on) to change this." });
    return null;
  }
  return user;
}

// Hand bind, step 1 (S-OIDC-8): password plus a current authenticator code (a backup code is not enough; the
// second step must be on). Answers the provider address the page then opens; the callback binds.
ssoRouter.post("/link", requireAuth, async (req: AuthedRequest, res) => {
  const user = await passwordAdmin(req, res);
  if (!user) return;
  if (user.oidc_key) return res.status(409).json({ error: "Single sign-on is already linked to this account." });
  if (!second.isOn(user)) return res.status(409).json({ error: "Turn on the second step first." });
  const proof = await second.proveOwner(req, user, req.body ?? {}, { backupOk: false });
  if ("error" in proof) return res.status(proof.status).json({ error: proof.error });
  const { client } = clientOf(req);
  const key = limitKey(client, SSO_LIMIT_NAME);
  if (limiter.blocked(key)) return res.status(429).json({ error: "Too many failed sign-ins. Try again in 15 minutes." });
  let begun;
  try {
    begun = (await sso.getProvider()).oidc.startLink(String(user.id));
  } catch (err: any) {
    if (!(err instanceof OIDCError)) throw err;
    limiter.fail(key);
    logSignin("single sign-on link could not start", loginOf(user), client, err.kind);
    return res.status(502).json({ error: "Single sign-on is not available right now." });
  }
  setCookie(req, res, sso.BINDING_COOKIE, begun.binding, OIDC_STATE_TTL);
  logSignin("single sign-on link started", loginOf(user), client);
  res.json({ url: begun.url });
});

// Removing the bind: password plus a current authenticator code, logged (S-OIDC-8).
ssoRouter.post("/unlink", requireAuth, async (req: AuthedRequest, res) => {
  const user = await passwordAdmin(req, res);
  if (!user) return;
  if (!user.oidc_key) return res.status(409).json({ error: "Single sign-on is not linked to this account." });
  const proof = await second.proveOwner(req, user, req.body ?? {}, { backupOk: false });
  if ("error" in proof) return res.status(proof.status).json({ error: proof.error });
  await pool.query("UPDATE users SET oidc_key = NULL WHERE id = $1", [user.id]);
  logSignin("single sign-on unlinked by hand", loginOf(user), clientOf(req).client);
  res.status(204).end();
});
