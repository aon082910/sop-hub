import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { api } from "./api/client";

export interface User {
  id: string;
  username: string | null;
  email: string | null;
  name: string;
  role: string;
}
interface Workspace {
  id: string;
  name: string;
}

interface AuthState {
  /** false until the first /auth/me answer, so the app does not flash the sign-in page */
  ready: boolean;
  user: User | null;
  workspace: Workspace | null;
  /** "second_step" when the account has one: then call loginCode with the code. */
  login: (username: string, password: string) => Promise<"done" | "second_step">;
  loginCode: (code: string) => Promise<void>;
  claim: (username: string, code: string, password: string, repeat: string) => Promise<void>;
  register: (email: string, password: string, name: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [ready, setReady] = useState(false);
  const [user, setUser] = useState<User | null>(null);
  const [workspace, setWorkspace] = useState<Workspace | null>(null);

  async function loadWorkspace() {
    const ws = await api.get<{ workspaces: Workspace[] }>("/workspaces");
    setWorkspace(ws.workspaces[0] ?? null);
  }

  useEffect(() => {
    // Versions before 1.1 kept a bearer token in localStorage; the session is a cookie now.
    localStorage.removeItem("sophub_token");
    localStorage.removeItem("sophub_user");
    api
      .get<{ user: User }>("/auth/me")
      .then(async (r) => {
        setUser(r.user);
        await loadWorkspace();
      })
      .catch(() => setUser(null))
      .finally(() => setReady(true));
  }, []);

  async function login(username: string, password: string): Promise<"done" | "second_step"> {
    const res = await api.post<{ user?: User; second_step?: boolean }>("/auth/login", { username, password });
    if (res.second_step || !res.user) return "second_step";
    setUser(res.user);
    await loadWorkspace();
    return "done";
  }

  async function loginCode(code: string) {
    const res = await api.post<{ user: User }>("/auth/login/code", { code });
    setUser(res.user);
    await loadWorkspace();
  }

  async function claim(username: string, code: string, password: string, repeat: string) {
    const res = await api.post<{ user: User }>("/auth/setup", { username, code, password, repeat });
    setUser(res.user);
    await loadWorkspace();
  }

  async function register(email: string, password: string, name: string) {
    const res = await api.post<{ user: User; workspace: Workspace }>("/auth/register", { email, password, name });
    setUser(res.user);
    setWorkspace(res.workspace);
  }

  async function logout() {
    await api.post("/auth/logout").catch(() => undefined);
    setUser(null);
    setWorkspace(null);
  }

  return (
    <AuthContext.Provider value={{ ready, user, workspace, login, loginCode, claim, register, logout }}>{children}</AuthContext.Provider>
  );
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
