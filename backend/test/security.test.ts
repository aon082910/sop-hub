// Run: npm test  (uses tsx; no database needed)
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "sophub-"));
process.env.UPLOAD_DIR = path.join(tmp, "uploads");
fs.mkdirSync(process.env.UPLOAD_DIR, { recursive: true });

const { jwtSecret, uploadHeaders } = await import("../src/services/security.js");
const { upload } = await import("../src/services/storage.js");
await import("express-async-errors");
const express = (await import("express")).default;

async function listen(app: any): Promise<{ base: string; close: () => void }> {
  const server: http.Server = await new Promise((r) => { const s = app.listen(0, "127.0.0.1", () => r(s)); });
  return { base: `http://127.0.0.1:${(server.address() as any).port}`, close: () => server.close() };
}

test("a placeholder JWT_SECRET is replaced by a generated private one that persists", () => {
  const dir = fs.mkdtempSync(path.join(tmp, "s-"));
  const a = jwtSecret({ JWT_SECRET: "change-me-to-a-long-random-string" } as any, dir);
  assert.ok(a.length >= 32 && a !== "change-me-to-a-long-random-string");
  assert.equal(jwtSecret({} as any, dir), a, "same secret on the next start");
  assert.equal(jwtSecret({ JWT_SECRET: "x".repeat(20) } as any, dir), "x".repeat(20), "a real value is used as given");
  assert.notEqual(jwtSecret({ JWT_SECRET: "short" } as any, dir), "short");
});

test("only image uploads are accepted and the stored extension is not chosen by the client", async () => {
  const app = express();
  app.post("/up", upload.single("image"), (req: any, res) => res.json({ name: req.file.filename }));
  app.use((err: any, _req: any, res: any, _next: any) => res.status(err.status ?? 500).json({ error: err.message }));
  const s = await listen(app);
  try {
    const bad = new FormData();
    bad.append("image", new Blob(["<script>alert(1)</script>"], { type: "text/html" }), "x.html");
    assert.equal((await fetch(s.base + "/up", { method: "POST", body: bad })).status, 400);

    const svg = new FormData();
    svg.append("image", new Blob(["<svg onload='alert(1)'/>"], { type: "image/svg+xml" }), "x.svg");
    assert.equal((await fetch(s.base + "/up", { method: "POST", body: svg })).status, 400);

    const ok = new FormData();
    ok.append("image", new Blob([Buffer.from([137, 80, 78, 71])], { type: "image/png" }), "evil.html");
    const r = await fetch(s.base + "/up", { method: "POST", body: ok });
    assert.equal(r.status, 200);
    assert.match((await r.json()).name, /\.png$/);
  } finally { s.close(); }
});

test("/uploads files are served with nosniff and a sandbox CSP", async () => {
  fs.writeFileSync(path.join(process.env.UPLOAD_DIR!, "logo.svg"), "<svg xmlns='http://www.w3.org/2000/svg'/>");
  const app = express();
  app.use("/uploads", uploadHeaders, express.static(process.env.UPLOAD_DIR!));
  const s = await listen(app);
  try {
    const r = await fetch(s.base + "/uploads/logo.svg");
    assert.equal(r.headers.get("x-content-type-options"), "nosniff");
    assert.match(r.headers.get("content-security-policy")!, /sandbox/);
  } finally { s.close(); }
});

test("a rejected promise in a route returns 500 and does not crash the process", async () => {
  const app = express();
  app.get("/boom", async () => { throw new Error("db password is hunter2"); });
  app.use((err: any, _req: any, res: any, _next: any) => res.status(500).json({ error: "Internal server error" }));
  const s = await listen(app);
  try {
    const r = await fetch(s.base + "/boom");
    assert.equal(r.status, 500);
    assert.equal((await r.json()).error, "Internal server error");
    assert.equal((await fetch(s.base + "/boom")).status, 500, "still alive");
  } finally { s.close(); }
});
