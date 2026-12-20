// The routes import their auth checks from here. The checks live in ../services/signin.ts
// (AoN Sign-In Spec: session cookie for the browser, sh_ tokens for the capture extension).
export { requireAuth, requireSession, requireAdmin, type AuthedRequest } from "../services/signin.js";
