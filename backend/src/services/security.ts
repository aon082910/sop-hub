import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { NextFunction, Request, Response } from "express";

const KNOWN_BAD = new Set(["", "change-me-to-a-long-random-string", "changeme", "secret"]);

let cached: string | undefined;

/**
 * The JWT signing secret. Use JWT_SECRET when it is a real value (16+ characters, not a placeholder);
 * otherwise make a random one once and keep it next to the uploads, so logins survive a restart and a
 * placeholder from an example file can never be used to forge a login token.
 */
export function jwtSecret(env: NodeJS.ProcessEnv = process.env, dataDir?: string): string {
  if (cached && !dataDir) return cached;
  const fromEnv = (env.JWT_SECRET ?? "").trim();
  let secret: string;
  if (fromEnv.length >= 16 && !KNOWN_BAD.has(fromEnv)) {
    secret = fromEnv;
  } else {
    const dir = dataDir ?? path.dirname(env.UPLOAD_DIR || "/data/uploads");
    const file = path.join(dir, "jwt-secret");
    try {
      secret = fs.readFileSync(file, "utf8").trim();
    } catch {
      secret = "";
    }
    if (secret.length < 32) {
      secret = crypto.randomBytes(32).toString("hex");
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(file, secret, { mode: 0o600 });
      console.log(`SOP-Hub: JWT_SECRET is missing or a placeholder; generated a private one in ${file}`);
    }
  }
  if (!dataDir) cached = secret;
  return secret;
}

/** Image types accepted for step screenshots, and the extension each one is stored with. */
export const IMAGE_TYPES: Record<string, string> = {
  "image/png": ".png",
  "image/jpeg": ".jpg",
  "image/webp": ".webp",
  "image/gif": ".gif",
};

/**
 * Headers for everything under /uploads. nosniff stops a browser from guessing a type, and the CSP with
 * `sandbox` means that even if a file is opened directly (an SVG logo, say) no script in it can run on the
 * app's origin and reach the login token. Images shown through <img> are unaffected.
 */
export function uploadHeaders(_req: Request, res: Response, next: NextFunction) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Content-Security-Policy", "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; sandbox");
  next();
}
