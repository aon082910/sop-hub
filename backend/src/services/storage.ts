import multer from "multer";
import path from "node:path";
import { nanoid } from "nanoid";
import { IMAGE_TYPES } from "./security.js";

const UPLOAD_DIR = process.env.UPLOAD_DIR || "/data/uploads";

export const upload = multer({
  storage: multer.diskStorage({
    destination: UPLOAD_DIR,
    filename: (_req, file, cb) => {
      // The extension comes from the checked image type, never from the uploaded file name.
      cb(null, `${nanoid()}${IMAGE_TYPES[file.mimetype] ?? ".png"}`);
    },
  }),
  limits: { fileSize: 15 * 1024 * 1024 },
  // Only real image types. An .html or .svg upload would otherwise be served from the app's own origin.
  fileFilter: (_req, file, cb) => {
    if (file.mimetype in IMAGE_TYPES) return cb(null, true);
    cb(Object.assign(new Error("Only PNG, JPEG, WebP or GIF images are allowed"), { status: 400 }) as any);
  },
});

export function uploadDir(): string {
  return UPLOAD_DIR;
}
