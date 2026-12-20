// The second step with an authenticator app (AoN Sign-In Spec 2.0.1, section 12, S-2FA-*): the secret at
// rest, the code check with its replay guard, backup codes and the pending second step after a right
// password. Optional per account: it is on when users.totp_secret is set. Single sign-on accounts never use
// it (the provider asks for its own second factor, S-OIDC-10).

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { Request, Response } from "express";
import { pool } from "../db/pool.js";
import { signin, limiter, limitKey, clientOf, logSignin, readCookie, setCookie, loginOf, type UserRow } from "./signin.js";

const { SecondStep, totpVerify, useBackupCode } = signin;

export const STEP_COOKIE = "sophub_2fa";

// S-2FA-5: pending second steps (5 minutes, 5 wrong codes), keyed by a random token in an HttpOnly cookie.
export const steps = new SecondStep();

// ---- Secret at rest (S-2FA-2) -----------------------------------------------------------------------
// AES-256-GCM with a random 12-byte nonce per secret and the account id as associated data, so a sealed
// secret copied to another account does not open. The 32-byte key lives in its own file, outside the
// database (SOPHUB_KEY_FILE, default totp.key next to the uploads folder: /config/totp.key in the image),
// owner-only, made at the first start. A database backup alone cannot open the secrets. If the key file is
// lost, sign in with a backup code and set the authenticator up again, or use reset-password.

export const KEY_FILE =
  process.env.SOPHUB_KEY_FILE || path.join(path.dirname(process.env.UPLOAD_DIR || "/data/uploads"), "totp.key");
let key: Buffer | null = null;

export function loadKey(): Buffer {
  if (key) return key;
  let k: Buffer;
  try {
    k = fs.readFileSync(KEY_FILE);
  } catch (err: any) {
    if (err?.code !== "ENOENT") throw err;
    const fresh = crypto.randomBytes(32);
    fs.mkdirSync(path.dirname(KEY_FILE), { recursive: true });
    try {
      fs.writeFileSync(KEY_FILE, fresh, { mode: 0o600, flag: "wx" });
      console.log(`SOP-Hub: made the key file for authenticator secrets (${KEY_FILE}). Back it up with /config.`);
      k = fresh;
    } catch (e: any) {
      if (e?.code !== "EEXIST") throw e;
      k = fs.readFileSync(KEY_FILE); // another process made it meanwhile
    }
  }
  if (k.length !== 32) throw new Error(`the key file ${KEY_FILE} is not 32 bytes`);
  key = k;
  return key;
}

const aad = (userId: string) => Buffer.from(`user:${userId}`, "utf8");

/** Seals a base32 secret for one account: base64 of nonce, ciphertext and tag. */
export function seal(userId: string, secret: string): string {
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", loadKey(), nonce);
  c.setAAD(aad(userId));
  const body = Buffer.concat([c.update(secret, "utf8"), c.final()]);
  return Buffer.concat([nonce, body, c.getAuthTag()]).toString("base64");
}

/** Opens a sealed secret, or returns null (wrong key file, another account's secret, damaged value). */
export function unseal(userId: string, sealed: string | null): string | null {
  try {
    const raw = Buffer.from(String(sealed ?? ""), "base64");
    if (raw.length < 12 + 16 + 1) return null;
    const d = crypto.createDecipheriv("aes-256-gcm", loadKey(), raw.subarray(0, 12));
    d.setAAD(aad(userId));
    d.setAuthTag(raw.subarray(raw.length - 16));
    return Buffer.concat([d.update(raw.subarray(12, raw.length - 16)), d.final()]).toString("utf8");
  } catch {
    return null;
  }
}

// ---- Codes ------------------------------------------------------------------------------------------

const nowSec = () => Date.now() / 1000;

function backupHashes(stored: string | null): string[] {
  try {
    const list = JSON.parse(stored || "[]");
    return Array.isArray(list) ? list.map(String) : [];
  } catch {
    return [];
  }
}

/**
 * Checks an authenticator code for the account and saves its step in the same write (S-2FA-1): the UPDATE
 * only changes the row while the stored step is older, so the same code never works twice, also when two
 * checks race. Returns true for an accepted code.
 */
export async function useTotpCode(userId: string, code: unknown): Promise<boolean> {
  const r = await pool.query("SELECT id, totp_secret, totp_last_step FROM users WHERE id = $1", [userId]);
  const row = r.rows[0];
  if (!row || !row.totp_secret) return false;
  const secret = unseal(row.id, row.totp_secret);
  if (!secret) return false;
  const step = totpVerify(secret, String(code ?? ""), Number(row.totp_last_step), nowSec());
  if (step === null) return false;
  const u = await pool.query(
    "UPDATE users SET totp_last_step = $1 WHERE id = $2 AND totp_last_step < $1 AND totp_secret = $3",
    [step, row.id, row.totp_secret]
  );
  return u.rowCount === 1;
}

/** Uses up a backup code (S-2FA-4): removed in a write that only succeeds on the set it was checked against. */
export async function useBackup(userId: string, code: unknown): Promise<boolean> {
  const r = await pool.query("SELECT id, totp_secret, backup_codes FROM users WHERE id = $1", [userId]);
  const row = r.rows[0];
  if (!row || !row.totp_secret || !row.backup_codes) return false;
  const { ok, rest } = useBackupCode(String(code ?? ""), backupHashes(row.backup_codes));
  if (!ok) return false;
  const u = await pool.query("UPDATE users SET backup_codes = $1 WHERE id = $2 AND backup_codes = $3", [
    JSON.stringify(rest),
    row.id,
    row.backup_codes,
  ]);
  return u.rowCount === 1;
}

export type CodeKind = "code" | "backup code";

/** An authenticator code or else a backup code. Returns which one worked, or null (wrong). */
export async function checkCode(userId: string, code: unknown): Promise<CodeKind | null> {
  if (await useTotpCode(userId, code)) return "code";
  if (await useBackup(userId, code)) return "backup code";
  return null;
}

export function isOn(user: Pick<UserRow, "totp_secret"> | undefined): boolean {
  return Boolean(user && user.totp_secret);
}

export function backupCodesLeft(user: Pick<UserRow, "totp_secret" | "backup_codes">): number {
  return isOn(user) ? backupHashes(user.backup_codes).length : 0;
}

// ---- Turning it on and off (S-2FA-2, S-2FA-3, S-2FA-4) ------------------------------------------------

/** Starts setting up an authenticator: a new secret, kept sealed as pending until its first code works. */
export async function beginEnrolment(user: UserRow): Promise<{ secret: string; uri: string }> {
  const secret = signin.newTOTPSecret();
  await pool.query("UPDATE users SET totp_pending = $1 WHERE id = $2", [seal(user.id, secret), user.id]);
  return { secret, uri: signin.totpURI("SOP-Hub", loginOf(user), secret) };
}

/**
 * Finishes setting up: the first working code turns the second step on, its step becomes the last used step,
 * and a new set of backup codes is made. Returns the codes (shown once), or null for a wrong code.
 */
export async function confirmEnrolment(user: UserRow, code: unknown): Promise<string[] | null> {
  const r = await pool.query("SELECT id, totp_pending, totp_secret FROM users WHERE id = $1", [user.id]);
  const row = r.rows[0];
  if (!row || !row.totp_pending || row.totp_secret) return null;
  const secret = unseal(row.id, row.totp_pending);
  if (!secret) return null;
  const step = totpVerify(secret, String(code ?? ""), 0, nowSec());
  if (step === null) return null;
  const { codes, hashes } = signin.newBackupCodes();
  const u = await pool.query(
    `UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_last_step = $1, backup_codes = $2
      WHERE id = $3 AND totp_pending = $4 AND totp_secret IS NULL`,
    [step, JSON.stringify(hashes), row.id, row.totp_pending]
  );
  return u.rowCount === 1 ? codes : null;
}

/** A new set of backup codes replaces the old one (S-2FA-4). Returns the codes, shown once. */
export async function newBackupCodes(user: UserRow): Promise<string[]> {
  const { codes, hashes } = signin.newBackupCodes();
  await pool.query("UPDATE users SET backup_codes = $1 WHERE id = $2 AND totp_secret IS NOT NULL", [JSON.stringify(hashes), user.id]);
  return codes;
}

/** Turns the second step off and forgets the secret and backup codes. */
export async function turnOff(userId: string): Promise<void> {
  await pool.query(
    "UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_last_step = 0, backup_codes = NULL WHERE id = $1",
    [userId]
  );
}

// ---- The pending second step after a right password (S-2FA-5) -------------------------------------------

export interface Pending {
  id: string;
  kind: "password" | "sso";
}

// The pending step remembers the account and how the sign-in started ("password", or "sso" for a
// hand-bound admin's single sign-on, S-OIDC-8), so the session made after the code has the right kind.
export function beginStep(req: Request, res: Response, user: UserRow, kind: Pending["kind"] = "password"): string {
  const token = steps.begin(`${user.id}|${kind}`); // throws PendingFullError when 10000 sign-ins wait
  setCookie(req, res, STEP_COOKIE, token, signin.SECOND_STEP_TTL);
  return token;
}

export function parsePending(who: string | null | undefined): Pending | null {
  const m = /^([0-9a-f-]{36})\|(password|sso)$/.exec(String(who ?? ""));
  return m ? { id: m[1], kind: m[2] as Pending["kind"] } : null;
}

export function stepToken(req: Request): string {
  return readCookie(req, STEP_COOKIE);
}

export function endStepCookie(req: Request, res: Response): void {
  setCookie(req, res, STEP_COOKIE, "", 0);
}

/**
 * S-2FA-3, S-OIDC-8: the signed-in account proves itself with its password and a current authenticator code
 * (or a backup code, when backupOk) before it changes its second step or its single sign-on bind, so a
 * browser left open is not enough. Wrong tries count toward the sign-in limiter.
 */
export async function proveOwner(
  req: Request,
  user: UserRow,
  body: { password?: unknown; code?: unknown },
  { backupOk = true }: { backupOk?: boolean } = {}
): Promise<{ kind: CodeKind } | { status: number; error: string }> {
  const { client } = clientOf(req);
  const name = loginOf(user);
  const key = limitKey(client, name);
  if (limiter.blocked(key)) return { status: 429, error: "Too many failed tries. Try again in 15 minutes." };
  const { password, code } = body ?? {};
  if (typeof password !== "string" || typeof code !== "string") return { status: 400, error: "password and code required" };
  const ok = user.source !== "sso" && user.password_hash !== "" && (await signin.verify(password, user.password_hash)).ok;
  let kind: CodeKind | null = null;
  if (ok) kind = (await useTotpCode(user.id, code)) ? "code" : backupOk && (await useBackup(user.id, code)) ? "backup code" : null;
  if (!kind) {
    limiter.fail(key);
    logSignin("account check failed", name, client, "wrong password or code");
    return { status: 401, error: "The password or the code is not right." };
  }
  limiter.success(key);
  if (kind === "backup code") logSignin("backup code used", name, client);
  return { kind };
}
