import { Router, type Response } from "express";
import { unlink } from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import { pool } from "../db/pool.js";
import { requireAuth, type AuthedRequest } from "../middleware/auth.js";
import { logoUpload, uploadDir } from "../services/storage.js";
import { brandSchema, readBrand, typstAvailable } from "../services/typstExport.js";

export const workspacesRouter = Router();
workspacesRouter.use(requireAuth);

workspacesRouter.get("/", async (req: AuthedRequest, res) => {
  const result = await pool.query(
    `SELECT w.id, w.name, w.created_at
     FROM workspaces w
     JOIN workspace_members m ON m.workspace_id = w.id
     WHERE m.user_id = $1
     ORDER BY w.created_at ASC`,
    [req.userId]
  );
  res.json({ workspaces: result.rows });
});

// ---- Branding for the branded PDF export ----

const idSchema = z.string().uuid();

/** Load the workspace's branding if the user is a member. Sends the error response and returns null otherwise. */
async function loadBranding(req: AuthedRequest, res: Response, requireOwner: boolean) {
  const id = idSchema.safeParse(req.params.id);
  if (!id.success) {
    res.status(400).json({ error: "Invalid workspace id" });
    return null;
  }
  const result = await pool.query<{ brand: unknown; owner_id: string }>(
    `SELECT w.brand, w.owner_id
     FROM workspaces w
     JOIN workspace_members m ON m.workspace_id = w.id
     WHERE w.id = $1 AND m.user_id = $2`,
    [id.data, req.userId]
  );
  const row = result.rows[0];
  if (!row) {
    res.status(404).json({ error: "Workspace not found" });
    return null;
  }
  if (requireOwner && row.owner_id !== req.userId) {
    res.status(403).json({ error: "Only the workspace owner can change branding" });
    return null;
  }
  return { workspaceId: id.data, brand: readBrand(row.brand) };
}

/** Remove a logo file we stored earlier. The name was validated by brandSchema, so it cannot leave the upload folder. */
async function removeLogoFile(name: string | null) {
  if (!name) return;
  try {
    await unlink(path.join(uploadDir(), path.basename(name)));
  } catch {
    // Already gone: nothing to do.
  }
}

workspacesRouter.get("/:id/branding", async (req: AuthedRequest, res) => {
  const loaded = await loadBranding(req, res, false);
  if (!loaded) return;
  res.json({ brand: loaded.brand, typstAvailable: await typstAvailable() });
});

// Settings only. The logo has its own endpoints, so this keeps whatever logo is stored.
const brandSettingsSchema = brandSchema.omit({ logo: true });

workspacesRouter.put("/:id/branding", async (req: AuthedRequest, res) => {
  const loaded = await loadBranding(req, res, true);
  if (!loaded) return;
  const parsed = brandSettingsSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.flatten() });

  const brand = { ...parsed.data, logo: loaded.brand.logo };
  await pool.query("UPDATE workspaces SET brand = $1 WHERE id = $2", [JSON.stringify(brand), loaded.workspaceId]);
  res.json({ brand });
});

workspacesRouter.post("/:id/branding/logo", logoUpload.single("logo"), async (req: AuthedRequest, res) => {
  const loaded = await loadBranding(req, res, true);
  if (!loaded) {
    // Do not leave an orphan file behind when the request was rejected.
    if (req.file) await removeLogoFile(req.file.filename);
    return;
  }
  if (!req.file) return res.status(400).json({ error: "Upload a PNG, JPG or SVG logo up to 2 MB (field name: logo)" });

  const brand = { ...loaded.brand, logo: req.file.filename };
  await pool.query("UPDATE workspaces SET brand = $1 WHERE id = $2", [JSON.stringify(brand), loaded.workspaceId]);
  await removeLogoFile(loaded.brand.logo);
  res.json({ brand });
});

workspacesRouter.delete("/:id/branding/logo", async (req: AuthedRequest, res) => {
  const loaded = await loadBranding(req, res, true);
  if (!loaded) return;
  const brand = { ...loaded.brand, logo: null };
  await pool.query("UPDATE workspaces SET brand = $1 WHERE id = $2", [JSON.stringify(brand), loaded.workspaceId]);
  await removeLogoFile(loaded.brand.logo);
  res.json({ brand });
});
