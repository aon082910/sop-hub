// The signed-in account's own second step (AoN Sign-In Spec 2.0.1, S-2FA-2 to S-2FA-4, S-2FA-7): set up an
// authenticator app, turn it off, make a new set of backup codes. Mounted at /auth/2fa.
// Single sign-on accounts have no password here and never use it (S-OIDC-10): the provider asks for its own.
import { Router, type Response } from "express";
import QRCode from "qrcode";
import { requireAuth, requireSession, clientOf, logSignin, userById, loginOf, type AuthedRequest, type UserRow } from "../services/signin.js";
import * as second from "../services/secondStep.js";

export const twoStepRouter = Router();
twoStepRouter.use(requireAuth, requireSession);

// The account of this session; only local password accounts may change a second step.
async function ownAccount(req: AuthedRequest, res: Response): Promise<UserRow | null> {
  const user = await userById(req.userId!);
  if (!user || !user.password_hash) {
    res.status(401).json({ error: "Not signed in" });
    return null;
  }
  if (user.source === "sso") {
    res.status(400).json({ error: "This account signs in with single sign-on; its second step is at the provider." });
    return null;
  }
  return user;
}

const log = (user: UserRow, req: AuthedRequest, what: string) => logSignin(what, loginOf(user), clientOf(req).client);

// Step 1 of turning it on: a new secret, shown once as text and as a QR code of its otpauth:// address.
twoStepRouter.post("/begin", async (req: AuthedRequest, res) => {
  const user = await ownAccount(req, res);
  if (!user) return;
  if (second.isOn(user)) return res.status(409).json({ error: "The second step is already on." });
  const { secret, uri } = await second.beginEnrolment(user);
  let qr: string | null = null;
  try {
    qr = await QRCode.toString(uri, { type: "svg", errorCorrectionLevel: "M", margin: 2 });
  } catch {
    /* the secret can still be typed in */
  }
  res.json({ secret, uri, qr });
});

// Step 2: the first working code turns it on; the backup codes are shown once.
twoStepRouter.post("/enable", async (req: AuthedRequest, res) => {
  const user = await ownAccount(req, res);
  if (!user) return;
  const codes = await second.confirmEnrolment(user, req.body?.code);
  if (!codes) return res.status(400).json({ error: "That code is not right. Check the time on your phone and try the next code." });
  log(user, req, "second step turned on");
  res.json({ backup_codes: codes });
});

// Turning it off needs the password and a current code or a backup code (S-2FA-3).
twoStepRouter.post("/disable", async (req: AuthedRequest, res) => {
  const user = await ownAccount(req, res);
  if (!user) return;
  if (!second.isOn(user)) return res.status(409).json({ error: "The second step is not on." });
  // A hand-bound admin's single sign-on depends on it (S-OIDC-8): remove the single sign-on link first.
  if (user.oidc_key) return res.status(409).json({ error: "Remove the single sign-on link first." });
  const proof = await second.proveOwner(req, user, req.body ?? {});
  if ("error" in proof) return res.status(proof.status).json({ error: proof.error });
  await second.turnOff(user.id);
  log(user, req, "second step turned off");
  res.status(204).end();
});

// A new set of 10 backup codes replaces the old one (S-2FA-4), with the same proof as turning it off.
twoStepRouter.post("/backup-codes", async (req: AuthedRequest, res) => {
  const user = await ownAccount(req, res);
  if (!user) return;
  if (!second.isOn(user)) return res.status(409).json({ error: "The second step is not on." });
  const proof = await second.proveOwner(req, user, req.body ?? {});
  if ("error" in proof) return res.status(proof.status).json({ error: proof.error });
  const codes = await second.newBackupCodes(user);
  log(user, req, "new set of backup codes made");
  res.json({ backup_codes: codes });
});
