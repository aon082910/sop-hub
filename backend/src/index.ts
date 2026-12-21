import "dotenv/config";
import "express-async-errors"; // a rejected promise in a route goes to the error handler instead of crashing the process
import express from "express";
import cors from "cors";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { authRouter } from "./routes/auth.js";
import { twoStepRouter } from "./routes/twoStep.js";
import { ssoRouter } from "./routes/sso.js";
import { workspacesRouter } from "./routes/workspaces.js";
import { foldersRouter } from "./routes/folders.js";
import { guidesRouter, publicGuidesRouter } from "./routes/guides.js";
import { stepsRouter } from "./routes/steps.js";
import { aiRouter } from "./routes/ai.js";
import { exportRouter } from "./routes/export.js";
import { captureRouter } from "./routes/capture.js";
import { uploadDir } from "./services/storage.js";
import { uploadHeaders } from "./services/security.js";
import { bootstrapAccounts, ensureSetupCode, writeGuard, referrerPolicy } from "./services/signin.js";
import { loadKey } from "./services/secondStep.js";
import { warmUp } from "./services/sso.js";

// The built frontend (single-container production image). Local `npm run dev` setups run the Vite dev
// server separately and never have this directory; sendPage then falls through to the next handler.
// FRONTEND_DIST points the tests (or a local run from source) at another build.
const frontendDist = path.resolve(process.env.FRONTEND_DIST || path.join(path.dirname(fileURLToPath(import.meta.url)), "public"));
const sendPage: express.RequestHandler = (_req, res, next) => {
  res.sendFile("index.html", { root: frontendDist }, (err) => {
    if (err && !res.headersSent) next();
  });
};

const app = express();
// S-CSRF-6: every page that posts sends Referrer-Policy: same-origin (never no-referrer).
app.use(referrerPolicy);
app.use(cors());
// Writes made with the session cookie must come from SOP-Hub's own pages (AoN Sign-In S-CSRF-*).
app.use(writeGuard);
app.use(express.json({ limit: "20mb" }));
app.use("/uploads", uploadHeaders, express.static(uploadDir()));

// The Docker health check (every 30 s) also notices a password cleared by reset-password and logs a new
// setup code (S-SETUP-7).
app.get("/health", async (_req, res) => {
  await ensureSetupCode().catch((err) => console.error("SOP-Hub: setup code check failed:", err));
  res.json({ ok: true });
});

app.use("/auth/2fa", twoStepRouter);
app.use("/auth/oidc", ssoRouter);
app.use("/auth", authRouter);
app.use("/workspaces", workspacesRouter);
app.use("/folders", foldersRouter);
// /guides/<id> is a page and an API path. A browser that opens or reloads it asks for text/html and gets
// the page (before the sign-in check: the page itself sends a signed-out visitor to /login). fetch calls,
// the extension and scripts do not ask for text/html and get the API. Vary keeps the browser from
// showing the cached answer of one for the other.
app.get("/guides/:id", (req, res, next) => {
  res.vary("Accept");
  if (String(req.headers.accept ?? "").includes("text/html")) return sendPage(req, res, next);
  next();
});
app.use("/guides", guidesRouter);
app.use("/public/guides", publicGuidesRouter);
app.use("/steps", stepsRouter);
app.use("/ai", aiRouter);
app.use("/export/guides", exportRouter);
app.use("/capture", captureRouter);

// Serve the built frontend. The API prefixes stay with the API, so an unknown API path is a 404, not the page.
app.use(express.static(frontendDist));
app.get(/^(?!\/(auth|workspaces|guides|public|steps|ai|export|capture|uploads|health)\b).*/, sendPage);

// eslint-disable-next-line @typescript-eslint/no-unused-vars
app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  console.error(err);
  const status = Number.isInteger(err?.status) && err.status >= 400 && err.status < 500 ? err.status : 500;
  // Server-side faults (database, file system) are logged, not described to the caller.
  res.status(status).json({ error: status === 500 ? "Internal server error" : err.message });
});

process.on("unhandledRejection", (reason) => console.error("unhandled rejection:", reason));

const port = Number(process.env.PORT) || 4000;
try {
  await bootstrapAccounts();
  await ensureSetupCode();
  loadKey(); // the key file for authenticator secrets (S-2FA-2), made at the first start
  await warmUp();
} catch (err) {
  console.error("SOP-Hub: could not prepare the sign-in accounts:", err);
  process.exit(1);
}
app.listen(port, () => console.log(`SOP-Hub backend listening on :${port}`));
