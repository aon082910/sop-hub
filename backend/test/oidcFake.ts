// A small OpenID Connect provider for the tests, on http://127.0.0.1 (loopback http is allowed, S-OIDC-5).
// It serves discovery and a token endpoint. issue() plays the provider's sign-in page: it reads state and
// nonce from the authorization address SOP-Hub sent the browser to, and returns a code whose ID token
// carries that nonce. The ID token is unsigned on purpose: SOP-Hub checks claims, not signatures (S-OIDC-5).
import http from "node:http";
import crypto from "node:crypto";
import type { AddressInfo } from "node:net";

const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");

export interface FakeProvider {
  base: string;
  tokenForms: Record<string, string>[];
  issue: (authUrl: string, who: { sub: string; name?: string }) => { code: string; state: string };
  close: () => void;
}

export async function startFakeProvider({ clientId = "sop-hub" } = {}): Promise<FakeProvider> {
  const codes = new Map<string, { nonce: string; sub: string; name?: string }>();
  const fake = { base: "", tokenForms: [] as Record<string, string>[] } as FakeProvider;
  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? "/", fake.base);
    const json = (status: number, body: unknown) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (url.pathname === "/.well-known/openid-configuration") {
      return json(200, { issuer: fake.base, authorization_endpoint: `${fake.base}/authorize`, token_endpoint: `${fake.base}/token` });
    }
    if (url.pathname === "/token" && req.method === "POST") {
      let body = "";
      req.on("data", (d) => (body += d));
      req.on("end", () => {
        const form = new URLSearchParams(body);
        fake.tokenForms.push(Object.fromEntries(form));
        const entry = codes.get(form.get("code") ?? "");
        codes.delete(form.get("code") ?? "");
        if (!entry) return json(400, { error: "invalid_grant" });
        const now = Math.floor(Date.now() / 1000);
        const claims: Record<string, unknown> = { iss: fake.base, aud: clientId, iat: now, exp: now + 300, nonce: entry.nonce, sub: entry.sub };
        if (entry.name) claims.preferred_username = entry.name;
        json(200, { access_token: "at", token_type: "Bearer", id_token: `${b64({ alg: "RS256", typ: "JWT" })}.${b64(claims)}.c2ln` });
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  fake.base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  fake.issue = (authUrl, { sub, name }) => {
    const q = new URL(authUrl).searchParams;
    const code = crypto.randomBytes(12).toString("hex");
    codes.set(code, { nonce: q.get("nonce") ?? "", sub, name });
    return { code, state: q.get("state") ?? "" };
  };
  fake.close = () => server.close();
  return fake;
}
