import { execFile } from "node:child_process";
import { copyFile, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import sharp from "sharp";
import { z } from "zod";
import { uploadDir } from "./storage.js";

// Branded PDF export. The Typst template (backend/templates/typst/guide.typ) owns all
// layout. This module only writes a data.json plus image files into a temp folder and
// runs `typst compile` on it. User text is passed as JSON strings, so it is displayed
// literally and can never be interpreted as Typst markup.

const here = path.dirname(fileURLToPath(import.meta.url));
// dist/services -> /app/templates (image) and src/services -> backend/templates (dev).
const TEMPLATE_DIR = path.resolve(here, "../../templates/typst");

const TYPST_TIMEOUT_MS = 60_000;
const IMAGE_EXTENSIONS = new Set([".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp"]);
const LOGO_NAME_PATTERN = /^[A-Za-z0-9_-]+\.(png|jpg|jpeg|svg)$/i;

export const THEMES = ["clean", "bold", "minimal"] as const;

export const brandSchema = z.object({
  companyName: z.string().trim().max(80).default(""),
  accent: z.string().regex(/^#[0-9a-fA-F]{6}$/, "Use a 6-digit hex colour such as #1F6FEB").default("#1F6FEB"),
  theme: z.enum(THEMES).default("clean"),
  footerText: z.string().trim().max(120).default(""),
  logo: z.string().regex(LOGO_NAME_PATTERN).nullable().default(null),
  coverPage: z.boolean().default(true),
  toc: z.boolean().default(true),
});

export type Brand = z.infer<typeof brandSchema>;

export const DEFAULT_BRAND: Brand = brandSchema.parse({});

/** Read a stored brand blob, falling back to defaults if it is empty or malformed. */
export function readBrand(raw: unknown): Brand {
  const parsed = brandSchema.safeParse(raw ?? {});
  return parsed.success ? parsed.data : DEFAULT_BRAND;
}

export interface ExportStep {
  title: string;
  instruction: string;
  image_path: string | null;
}

export interface ExportGuide {
  title: string;
  description: string;
  steps: ExportStep[];
  brand: Brand;
}

let typstChecked: boolean | undefined;

/** True when the `typst` binary can run (the Docker image installs it). */
export async function typstAvailable(): Promise<boolean> {
  if (typstChecked !== undefined) return typstChecked;
  typstChecked = await new Promise<boolean>((resolve) => {
    execFile("typst", ["--version"], { timeout: 5000 }, (err) => resolve(!err));
  });
  return typstChecked;
}

/** Copy an uploaded image into the render folder if it exists and decodes. */
async function stageImage(storedName: string, destDir: string, destBase: string): Promise<string | null> {
  const safeName = path.basename(storedName); // never follow a path out of the upload folder
  const ext = path.extname(safeName).toLowerCase();
  if (!IMAGE_EXTENSIONS.has(ext)) return null;
  const src = path.join(uploadDir(), safeName);
  try {
    await sharp(src).metadata(); // rejects missing or corrupt files before Typst sees them
    const dest = `${destBase}${ext}`;
    await copyFile(src, path.join(destDir, dest));
    return dest;
  } catch {
    return null;
  }
}

function runTypst(dir: string, theme: string): Promise<void> {
  return new Promise((resolve, reject) => {
    execFile(
      "typst",
      ["compile", "--root", dir, path.join(dir, "guide.typ"), path.join(dir, "out.pdf"), "--input", `theme=${theme}`],
      { timeout: TYPST_TIMEOUT_MS, cwd: dir, maxBuffer: 1024 * 1024, env: { PATH: process.env.PATH, HOME: dir } },
      (err, _stdout, stderr) => {
        if (err) reject(new Error(`Typst failed: ${(stderr || err.message).toString().slice(0, 600)}`));
        else resolve();
      }
    );
  });
}

export async function renderGuidePdf(guide: ExportGuide): Promise<Buffer> {
  const dir = await mkdtemp(path.join(os.tmpdir(), "sophub-typst-"));
  try {
    await copyFile(path.join(TEMPLATE_DIR, "guide.typ"), path.join(dir, "guide.typ"));

    const logo = guide.brand.logo ? await stageImage(guide.brand.logo, dir, "logo") : null;

    const steps = [];
    for (const [i, step] of guide.steps.entries()) {
      const image = step.image_path ? await stageImage(step.image_path, dir, `img-${i + 1}`) : null;
      steps.push({ title: step.title, instruction: step.instruction, image });
    }

    const data = {
      title: guide.title,
      description: guide.description,
      generatedOn: new Date().toISOString().slice(0, 10),
      brand: {
        companyName: guide.brand.companyName,
        accent: guide.brand.accent,
        footerText: guide.brand.footerText,
        logo,
        coverPage: guide.brand.coverPage,
        toc: guide.brand.toc,
      },
      steps,
    };
    await writeFile(path.join(dir, "data.json"), JSON.stringify(data), "utf-8");

    await runTypst(dir, guide.brand.theme);
    return await readFile(path.join(dir, "out.pdf"));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
