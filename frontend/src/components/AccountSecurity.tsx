import { useEffect, useState, type FormEvent } from "react";
import { api } from "../api/client";
import { useAuth } from "../auth";

export interface Security {
  source: "local" | "sso";
  session_kind: "password" | "sso";
  totp: boolean;
  backup_codes_left: number;
  sso_bound: boolean;
  sso_enabled: boolean;
}

/**
 * The second step with an authenticator app (AoN Sign-In 2.0.1, section 12) and, for the admin, the
 * single sign-on link (S-OIDC-8). Turning it off, new backup codes and the single sign-on link all ask
 * for the password and a current code.
 */
export default function AccountSecurity({ security, reload }: { security: Security; reload: () => void }) {
  const { user } = useAuth();
  const [enrol, setEnrol] = useState<{ secret: string; qr: string | null } | null>(null);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [backup, setBackup] = useState<string[] | null>(null);
  const [msg, setMsg] = useState("");

  // The answer of a single sign-on link round-trip comes back as /settings?sso_link=<message>.
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const link = params.get("sso_link");
    if (link) {
      setMsg(link);
      window.history.replaceState(null, "", window.location.pathname);
    }
  }, []);

  if (security.source === "sso") {
    return (
      <div className="card">
        <h2 style={{ fontSize: 16, marginTop: 0 }}>Second step</h2>
        <p style={{ color: "var(--muted)", fontSize: 13 }}>
          This account signs in with single sign-on. Its second step is set up at the sign-in provider.
        </p>
      </div>
    );
  }

  const run = async (fn: () => Promise<void>) => {
    setMsg("");
    try {
      await fn();
    } catch (err) {
      setMsg((err as Error).message);
    }
  };

  const begin = () =>
    run(async () => {
      setBackup(null);
      const r = await api.post<{ secret: string; qr: string | null }>("/auth/2fa/begin");
      setEnrol({ secret: r.secret, qr: r.qr });
      setCode("");
    });

  const enable = (e: FormEvent) => {
    e.preventDefault();
    return run(async () => {
      const r = await api.post<{ backup_codes: string[] }>("/auth/2fa/enable", { code });
      setEnrol(null);
      setCode("");
      setBackup(r.backup_codes);
      reload();
    });
  };

  const withProof = (path: string, after: (r: any) => void) =>
    run(async () => {
      const r = await api.post<any>(path, { password, code });
      setPassword("");
      setCode("");
      after(r);
      reload();
    });

  const isAdmin = user?.role === "admin";

  return (
    <div className="card">
      <h2 style={{ fontSize: 16, marginTop: 0 }}>Second step</h2>
      {!security.totp && !enrol && (
        <>
          <p style={{ color: "var(--muted)", fontSize: 13 }}>
            Off. With it on, signing in asks for a code from an authenticator app (for example Aegis, 2FAS or Google
            Authenticator) after the password.
          </p>
          <button className="btn" onClick={begin}>
            Set up an authenticator app
          </button>
        </>
      )}
      {enrol && (
        <form onSubmit={enable}>
          <p style={{ fontSize: 13 }}>Scan this code with the authenticator app, or type the key in. Then enter the 6-digit code it shows.</p>
          {enrol.qr && <div style={{ width: 200, background: "#fff" }} dangerouslySetInnerHTML={{ __html: enrol.qr }} />}
          <p style={{ fontSize: 13 }}>
            Key: <code style={{ userSelect: "all" }}>{enrol.secret}</code>
          </p>
          <label>Code from the app</label>
          <input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" required />
          <button className="btn" type="submit">
            Turn on
          </button>{" "}
          <button className="btn secondary" type="button" onClick={() => setEnrol(null)}>
            Cancel
          </button>
        </form>
      )}
      {backup && (
        <div>
          <p style={{ fontSize: 13 }}>
            <strong>Backup codes.</strong> Each works once, in place of a code from the app. Keep them somewhere safe: they
            are shown only now.
          </p>
          <pre style={{ fontSize: 13 }}>{backup.join("\n")}</pre>
          <button className="btn secondary" onClick={() => setBackup(null)}>
            I have saved them
          </button>
        </div>
      )}
      {security.totp && (
        <>
          <p style={{ color: "var(--muted)", fontSize: 13 }}>
            On. {security.backup_codes_left} backup code{security.backup_codes_left === 1 ? "" : "s"} left.
            {security.backup_codes_left < 3 ? " Make a new set soon." : ""}
          </p>
          <label>Password</label>
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
          <label>Code from the app (or a backup code)</label>
          <input value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" />
          <button className="btn secondary" onClick={() => withProof("/auth/2fa/backup-codes", (r) => setBackup(r.backup_codes))}>
            New backup codes
          </button>{" "}
          <button className="btn secondary" onClick={() => withProof("/auth/2fa/disable", () => setMsg("The second step is off."))}>
            Turn off
          </button>
          {isAdmin && security.sso_enabled && (
            <div style={{ marginTop: 12 }}>
              <p style={{ color: "var(--muted)", fontSize: 13 }}>
                Single sign-on: {security.sso_bound ? "linked to this account." : "not linked."} Linking needs the password and
                a current code from the app (not a backup code), in a session signed in with the password.
              </p>
              {security.sso_bound ? (
                <button className="btn secondary" onClick={() => withProof("/auth/oidc/unlink", () => setMsg("Single sign-on is no longer linked."))}>
                  Remove the single sign-on link
                </button>
              ) : (
                <button
                  className="btn secondary"
                  onClick={() =>
                    run(async () => {
                      const r = await api.post<{ url: string }>("/auth/oidc/link", { password, code });
                      window.location.href = r.url;
                    })
                  }
                >
                  Link single sign-on to this account
                </button>
              )}
            </div>
          )}
        </>
      )}
      {msg && <p style={{ fontSize: 13 }}>{msg}</p>}
    </div>
  );
}
