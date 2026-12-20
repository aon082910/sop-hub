import { useEffect, useState, type FormEvent } from "react";
import { api } from "../api/client";
import { useAuth } from "../auth";
import AccountSecurity, { type Security } from "./AccountSecurity";

interface Token {
  id: string;
  name: string;
  created_at: string;
  last_used_at: string | null;
}

const when = (s: string | null) => (s ? new Date(s).toLocaleString() : "never");

/** Password change, capture-extension tokens and (for admins) self-registration. */
export default function AccountSettings() {
  const { user } = useAuth();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [pwMsg, setPwMsg] = useState("");
  const [tokens, setTokens] = useState<Token[]>([]);
  const [registration, setRegistration] = useState<boolean | null>(null);
  const [ssoCreate, setSsoCreate] = useState(false);
  const [security, setSecurity] = useState<Security | null>(null);

  async function loadSecurity() {
    setSecurity((await api.get<{ security: Security }>("/auth/me")).security);
  }
  const [error, setError] = useState("");

  async function loadTokens() {
    setTokens((await api.get<{ tokens: Token[] }>("/auth/tokens")).tokens);
  }

  useEffect(() => {
    loadTokens().catch((e) => setError(e.message));
    loadSecurity().catch((e) => setError(e.message));
    if (user?.role === "admin") {
      api
        .get<{ registration_enabled: boolean; sso_create_accounts: boolean }>("/auth/settings")
        .then((s) => {
          setRegistration(s.registration_enabled);
          setSsoCreate(s.sso_create_accounts);
        })
        .catch((e) => setError(e.message));
    }
  }, [user?.role]);

  async function changePassword(e: FormEvent) {
    e.preventDefault();
    setPwMsg("");
    try {
      if (next !== repeat) throw new Error("The two new passwords do not match.");
      await api.post("/auth/change-password", { currentPassword: current, newPassword: next, repeat });
      setCurrent("");
      setNext("");
      setRepeat("");
      setPwMsg("Password changed. Your other browser sessions are signed out.");
    } catch (err) {
      setPwMsg((err as Error).message);
    }
  }

  async function revoke(id: string) {
    await api.del(`/auth/tokens/${id}`).catch((e) => setError(e.message));
    await loadTokens().catch((e) => setError(e.message));
  }

  async function toggleRegistration(on: boolean) {
    const r = await api.put<{ registration_enabled: boolean }>("/auth/settings", { registration_enabled: on });
    setRegistration(r.registration_enabled);
  }

  async function toggleSsoCreate(on: boolean) {
    const r = await api.put<{ sso_create_accounts: boolean }>("/auth/settings", { sso_create_accounts: on });
    setSsoCreate(r.sso_create_accounts);
  }

  return (
    <>
      <div className="card">
        <h2 style={{ fontSize: 16, marginTop: 0 }}>Account</h2>
        <p style={{ color: "var(--muted)", fontSize: 13 }}>
          Signed in as <strong>{user?.username ?? user?.email}</strong>
          {user?.role === "admin" ? " (admin)" : ""}.
        </p>
        {security?.source === "sso" ? (
          <p style={{ fontSize: 13 }}>This account signs in with single sign-on and has no password here.</p>
        ) : (
        <form onSubmit={changePassword}>
          <label>Current password</label>
          <input type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" required />
          <label>New password (12 characters or more)</label>
          <input type="password" value={next} onChange={(e) => setNext(e.target.value)} minLength={12} autoComplete="new-password" required />
          <label>New password again</label>
          <input type="password" value={repeat} onChange={(e) => setRepeat(e.target.value)} autoComplete="new-password" required />
          {pwMsg && <p style={{ fontSize: 13 }}>{pwMsg}</p>}
          <button className="btn" type="submit">
            Change password
          </button>
        </form>
        )}
      </div>

      {security && <AccountSecurity security={security} reload={() => loadSecurity().catch((e) => setError(e.message))} />}

      <div className="card">
        <h2 style={{ fontSize: 16, marginTop: 0 }}>Capture extension sign-ins</h2>
        <p style={{ color: "var(--muted)", fontSize: 13 }}>
          Each browser where the SOP-Hub Capture extension is signed in. They can only upload captures. Revoke one you no
          longer use.
        </p>
        {tokens.length === 0 && <p style={{ fontSize: 13 }}>None.</p>}
        {tokens.map((t) => (
          <div key={t.id} className="guide-list-item">
            <div>
              <div>{t.name}</div>
              <div style={{ color: "var(--muted)", fontSize: 12 }}>
                Signed in {when(t.created_at)}, last used {when(t.last_used_at)}
              </div>
            </div>
            <button className="btn secondary" onClick={() => revoke(t.id)}>
              Revoke
            </button>
          </div>
        ))}
      </div>

      {user?.role === "admin" && registration !== null && (
        <div className="card">
          <h2 style={{ fontSize: 16, marginTop: 0 }}>Registration</h2>
          <label style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <input
              type="checkbox"
              style={{ width: "auto", margin: 0 }}
              checked={registration}
              onChange={(e) => toggleRegistration(e.target.checked).catch((err) => setError(err.message))}
            />
            Let anyone who can reach this server create an account (each gets its own workspace)
          </label>
          {security?.sso_enabled && (
            <label style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 8 }}>
              <input
                type="checkbox"
                style={{ width: "auto", margin: 0 }}
                checked={ssoCreate}
                onChange={(e) => toggleSsoCreate(e.target.checked).catch((err) => setError(err.message))}
              />
              Make a member account (with its own workspace) at a person's first single sign-on
            </label>
          )}
        </div>
      )}
      {error && <p style={{ color: "#e35d5d" }}>{error}</p>}
    </>
  );
}
