import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "../auth";
import { api } from "../api/client";

interface Status {
  first_run: boolean;
  setup_pending: boolean;
  setup_local: boolean;
  registration_enabled: boolean;
}

export default function Login() {
  const { login, claim } = useAuth();
  const navigate = useNavigate();
  const [status, setStatus] = useState<Status | null>(null);
  const [mode, setMode] = useState<"login" | "setup">("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [repeat, setRepeat] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    api
      .get<Status>("/auth/status")
      .then((s) => {
        setStatus(s);
        // A new install opens on the setup form; after a reset it is one click away.
        if (s.first_run) setMode("setup");
      })
      .catch(() => undefined);
  }, []);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      if (mode === "setup") {
        if (password !== repeat) throw new Error("The two passwords do not match.");
        await claim(username, code, password, repeat);
      } else {
        await login(username, password);
      }
      navigate("/");
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <div style={{ maxWidth: 380, margin: "80px auto" }}>
      <h1>SOP-Hub</h1>
      <form className="card" onSubmit={onSubmit}>
        {mode === "setup" && (
          <>
            <h2 style={{ fontSize: 16, marginTop: 0 }}>Set a password with a setup code</h2>
            <p style={{ color: "var(--muted)", fontSize: 13 }}>
              The setup code is in the server log (Unraid: Docker &gt; SOP-Hub &gt; Logs). It works once, only from your
              local network. The first account is <code>aon0829</code> unless <code>AUTH_USERNAME</code> says otherwise.
            </p>
            {status && !status.setup_local && (
              <p style={{ color: "#e35d5d", fontSize: 13 }}>
                This browser is not on the server's local network, so setup will be refused here.
              </p>
            )}
          </>
        )}
        <label>Username or email</label>
        <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required />
        {mode === "setup" && (
          <>
            <label>Setup code</label>
            <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="XXXX-XXXX-XXXX-XXXX" autoComplete="off" required />
          </>
        )}
        <label>{mode === "setup" ? "New password (12 characters or more)" : "Password"}</label>
        <input
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          type="password"
          autoComplete={mode === "setup" ? "new-password" : "current-password"}
          minLength={mode === "setup" ? 12 : undefined}
          required
        />
        {mode === "setup" && (
          <>
            <label>New password again</label>
            <input value={repeat} onChange={(e) => setRepeat(e.target.value)} type="password" autoComplete="new-password" required />
          </>
        )}
        {error && <p style={{ color: "#e35d5d" }}>{error}</p>}
        <button className="btn" type="submit">
          {mode === "setup" ? "Set password and sign in" : "Sign in"}
        </button>
      </form>
      {mode === "login" && status?.setup_pending && (
        <p>
          <a href="#" onClick={(e) => (e.preventDefault(), setMode("setup"), setError(""))}>
            Set a password with a setup code
          </a>
        </p>
      )}
      {mode === "setup" && (
        <p>
          <a href="#" onClick={(e) => (e.preventDefault(), setMode("login"), setError(""))}>
            Back to sign in
          </a>
        </p>
      )}
      {mode === "login" && status?.registration_enabled && (
        <p>
          No account? <Link to="/register">Register</Link>
        </p>
      )}
    </div>
  );
}
