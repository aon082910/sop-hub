// Single sign-on with OpenID Connect (AoN Sign-In Spec 2.1.0, section 11, S-OIDC-*). Off until OIDC_ISSUER,
// OIDC_CLIENT_ID and OIDC_REDIRECT_URL are set (plus OIDC_CLIENT_SECRET for a confidential client): until
// then the sign-in page shows no button and the routes answer 404. The HTTP side (discovery, token request,
// answer limits) is the shared module's lib/aon-signin/sso.js (S-OIDC-11); this file keeps the accounts.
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
import { SSO, ssoConfigFromEnv } from "../lib/aon-signin/sso.js";

const { OIDCError } = signin;
export { OIDCError };

// The password hash of an account made for single sign-on: no password verifies against it, and it is not
// "" (which means "waiting for a setup code"), so the setup code can never claim such an account.
export const SSO_HASH = "!sso";
// SOP-Hub's own binding cookie name (S-OIDC-11): the module's default, aon_oidc, is shared by apps on one host.
export const BINDING_COOKIE = "sophub_oidc";

// One SSO client for the life of the process: it keeps the pending sign-ins and the discovery document.
// redirect_uri is OIDC_REDIRECT_URL, never built from the Host header (S-OIDC-9).
let client: SSO | null = null;
function current(): SSO {
  client ??= new SSO(ssoConfigFromEnv(), { cookie: BINDING_COOKIE });
  return client;
}

/** True when single sign-on is set up and its settings can work. */
export function enabled(): boolean {
  return current().enabled;
}

/** OIDC_PROVIDER_2FA (S-OIDC-8, S-OIDC-10): on only when this app's client at the provider requires its second factor. */
export function providerTwoFactor(): boolean {
  return current().providerTwoFactor;
}

/** Reads the discovery document at start, so a wrong setting shows in the log early. Never fails the start. */
export async function warmUp(): Promise<void> {
  const c = current();
  if (c.problem) {
    console.log(`SOP-Hub: single sign-on is off: ${c.problem}.`);
    return;
  }
  if (!c.enabled) {
    console.log("SOP-Hub: single sign-on is off (OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_REDIRECT_URL are not all set).");
    return;
  }
  try {
    await c.discover();
    console.log(`SOP-Hub: single sign-on is on (provider ${c.issuer}).`);
  } catch (err: any) {
    console.log(`SOP-Hub: single sign-on provider could not be read (${err?.kind || "error"}); will try again at the next sign-in.`);
  }
}

/** Starts a sign-in, or a hand-bind round-trip for an account (S-OIDC-8). Returns { url, binding }; throws OIDCError. */
export function begin(account = "") {
  return current().begin(account);
}

/**
 * The provider's answer (S-OIDC-4, S-OIDC-5): checks the callback, trades the code at the token endpoint and
 * checks the ID token. Returns { claims, link }. Throws OIDCError (log its kind only, never the values, S-LOG-1).
 */
export function finish(query: Record<string, unknown>, binding: string) {
  return current().finish(query, binding);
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
