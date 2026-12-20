import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev: the backend runs on :4000 (npm run dev in backend/). The API paths are proxied so the browser
// sees one origin and the session cookie works. Page loads (Accept: text/html) stay with Vite, because
// /guides/<id> is both a page and an API path.
const backend = process.env.SOPHUB_BACKEND ?? "http://localhost:4000";
const apiPaths = ["/auth", "/workspaces", "/folders", "/guides", "/public", "/steps", "/ai", "/export", "/capture", "/uploads", "/health"];

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: Object.fromEntries(
      apiPaths.map((p) => [
        p,
        {
          target: backend,
          bypass: (req: { headers: Record<string, string | string[] | undefined>; url?: string }) =>
            String(req.headers.accept ?? "").includes("text/html") ? req.url : undefined,
        },
      ])
    ),
  },
});
