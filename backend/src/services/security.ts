import type { NextFunction, Request, Response } from "express";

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
 * app's origin. Images shown through <img> are unaffected.
 */
export function uploadHeaders(_req: Request, res: Response, next: NextFunction) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Content-Security-Policy", "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; sandbox");
  next();
}
