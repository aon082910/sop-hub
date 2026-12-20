// Single sign-on with OpenID Connect (AoN Sign-In Spec 2.0.1, section 11, S-OIDC-*). Off until OIDC_ISSUER,
// OIDC_CLIENT_ID and OIDC_REDIRECT_URL are set (plus OIDC_CLIENT_SECRET for a confidential client): until
// then the sign-in page shows no button and the routes answer 404. The module does no HTTP; this file
// fetches the provider's discovery document and posts to its token endpoint, never following redirects.
//
// Which account a sign-in reaches (S-OIDC-7, S-OIDC-8):
// - the account whose oidc_key equals the ID token's "issuer|sub";
// - else, only when the admin setting "sso_create_accounts" is on, a new member account named after the
//   provider's user name (with its own workspace, like a registration), if no account has that name or
//   email. Never an admin, never an account with a password.
// The admin account gets a key only by hand (POST /auth/oidc/link): password plus a current authenticator
// code. SOP-Hub has no admin page for other accounts, so it has no "linked by name" path.

import { pool } from "../db/pool.js";
import { signin, getSetting, userById, USERNAME_RE, type UserRow } from "./signin.js";

const { OIDC, OIDCError, checkDiscovery, idTokenFrom } = signin;
export { OIDCError };

// The password hash of an account made for single sign-on: no password verifies against it, and it is not
// "" (which means "waiting for a setup code"), so the setup code can never claim such an account.
export const SSO_HASH = "!sso";
export const BINDING_COOKIE = "sophub_oidc";
const DISCOVERY_MAX_AGE = 6 * 60 * 60 * 1000;

const yes = (v: unknown) => /^(1|true|yes|on)$/i.test(String(v ?? "").trim());

export function config() {
  return {
    issuer: String(process.env.OIDC_ISSUER ?? "").trim(),
    clientId: String(process.env.OIDC_CLIENT_ID ?? "").trim(),
    clientSecret: String(process.env.OIDC_CLIENT_SECRET ?? ""),
    redirectUrl: String(process.env.OIDC_REDIRECT_URL ?? "").trim(),
    // S-OIDC-8, S-OIDC-10: on only when this app's client at the provider requires the provider's second
    // factor (Authelia: authorization_policy: two_factor). Then a hand-bound admin's SSO sign-in skips
    // SOP-Hub's own second step.
    providerTwoFactor: yes(process.env.OIDC_PROVIDER_2FA),
  };
}

export function enabled(): boolean {
  const c = config();
  return Boolean(c.issuer && c.clientId && c.redirectUrl);
}

type OIDCClient = InstanceType<typeof OIDC>;

// One OIDC object for the life of the process (it keeps the pending sign-ins); its authorization endpoint
// comes from discovery, read again after DISCOVERY_MAX_AGE.
let provider: { oidc: OIDCClient; tokenEndpoint: string; loadedAt: number } | null = null;

async function getJSON(url: string, init: RequestInit) {
  const r = await fetch(url, { ...init, redirect: "error", signal: AbortSignal.timeout(15000) });
  let body: any = null;
  try {
    body = await r.json();
  } catch {
    /* not JSON */
  }
  return { ok: r.ok, status: r.status, body };
}

/** The checked provider (S-OIDC-6). Throws OIDCError("discovery") when it cannot be read or does not pass. */
export async function getProvider() {
  const c = config();
  if (provider && Date.now() - provider.loadedAt < DISCOVERY_MAX_AGE) return provider;
  let doc: any;
  try {
    const r = await getJSON(`${c.issuer.replace(/\/+$/, "")}/.well-known/openid-configuration`, { headers: { accept: "application/json" } });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    doc = r.body;
  } catch {
    throw new OIDCError("discovery");
  }
  checkDiscovery(c.issuer, doc);
  if (provider) {
    provider.oidc.authorizationEndpoint = doc.authorization_endpoint;
    provider.tokenEndpoint = doc.token_endpoint;
    provider.loadedAt = Date.now();
  } else {
    provider = {
      oidc: new OIDC({ issuer: c.issuer, clientId: c.clientId, redirectUrl: c.redirectUrl, authorizationEndpoint: doc.authorization_endpoint }),
      tokenEndpoint: doc.token_endpoint,
      loadedAt: Date.now(),
    };
  }
  return provider;
}

/** Reads the discovery document at start, so a wrong setting shows in the log early. Never fails the start. */
export async function warmUp(): Promise<void> {
  if (!enabled()) {
    console.log("SOP-Hub: single sign-on is off (OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_REDIRECT_URL are not all set).");
    return;
  }
  try {
    await getProvider();
    console.log(`SOP-Hub: single sign-on is on (provider ${config().issuer}).`);
  } catch (err: any) {
    console.log(`SOP-Hub: single sign-on provider could not be read (${err?.kind || "error"}); will try again at the next sign-in.`);
  }
}

/**
 * The provider's answer (S-OIDC-4, S-OIDC-5): checks the callback, trades the code at the token endpoint and
 * checks the ID token. Throws OIDCError (log its kind only, never the values, S-LOG-1).
 */
export async function finish(query: Record<string, unknown>, binding: string) {
  const p = await getProvider();
  const cb = p.oidc.callback(query, binding);
  const form = p.oidc.tokenForm(cb);
  const secret = config().clientSecret;
  if (secret) form.set("client_secret", secret); // client_secret_post
  let r;
  try {
    r = await getJSON(p.tokenEndpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: form.toString(),
    });
  } catch {
    throw new OIDCError("token");
  }
  if (!r.ok) throw new OIDCError("token");
  const claims = p.oidc.checkIDToken(idTokenFrom(r.body), cb);
  return { cb, claims };
}

type Claims = { key: string; claims: Record<string, unknown> };

/** A provider user name as a SOP-Hub username, or "" when it cannot be one. */
function nameFrom(claims: Claims): string {
  const v = claims.claims.preferred_username;
  if (typeof v !== "string") return "";
  const name = v.trim();
  return USERNAME_RE.test(name) ? name : "";
}

/**
 * The account an SSO sign-in reaches, making one where the setting allows (S-OIDC-7, S-OIDC-8).
 * Returns { user } or { refused: reason } (the reason goes to the log only).
 */
export async function accountFor(claims: Claims): Promise<{ user: UserRow } | { refused: string }> {
  const bound = await pool.query("SELECT id FROM users WHERE oidc_key = $1", [claims.key]);
  if (bound.rowCount) return { user: (await userById(bound.rows[0].id))! };
  const name = nameFrom(claims);
  if (!name) return { refused: "no usable preferred_username" };
  if ((await getSetting("sso_create_accounts", false)) !== true) return { refused: "no account for this sign-in" };
  // Never makes an account whose name is taken (an admin's name included, S-OIDC-8).
  const client = await pool.connect();
  let id: string;
  try {
    await client.query("BEGIN");
    await client.query("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE");
    const taken = await client.query("SELECT 1 FROM users WHERE lower(username) = lower($1) OR lower(email) = lower($1)", [name]);
    if (taken.rowCount) {
      await client.query("ROLLBACK");
      return { refused: "user name taken by an account without single sign-on" };
    }
    id = (
      await client.query(
        "INSERT INTO users (username, email, password_hash, name, role, source, oidc_key) VALUES ($1, NULL, $2, $1, 'member', 'sso', $3) RETURNING id",
        [name, SSO_HASH, claims.key]
      )
    ).rows[0].id;
    const ws = await client.query("INSERT INTO workspaces (name, owner_id) VALUES ('My Workspace', $1) RETURNING id", [id]);
    await client.query("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'admin')", [ws.rows[0].id, id]);
    await client.query("COMMIT");
  } catch {
    await client.query("ROLLBACK").catch(() => undefined);
    return { refused: "could not make the account" };
  } finally {
    client.release();
  }
  console.log(`SOP-Hub: made member account "${name}" at its first single sign-on.`);
  return { user: (await userById(id))! };
}

/**
 * Hand bind (S-OIDC-8): binds the ID token's key to the account the link round-trip was started for, only if
 * the session making the callback is that account and neither it nor any other account has the key.
 * Returns "" on success or the reason for the log.
 */
export async function bindByHand(linkAccount: string, sessionUserId: string | undefined, claims: Claims): Promise<string> {
  if (String(sessionUserId ?? "") !== linkAccount) return "the callback came in another session";
  const user = await userById(linkAccount);
  if (!user) return "account removed";
  if (user.oidc_key) return "account already has single sign-on";
  try {
    const r = await pool.query("UPDATE users SET oidc_key = $1 WHERE id = $2 AND oidc_key IS NULL", [claims.key, user.id]);
    if (r.rowCount !== 1) return "account was bound meanwhile";
  } catch {
    return "that sign-in is already bound to another account";
  }
  return "";
}
