// Empty string = same-origin relative requests (the production single-container
// image serves the API and the built frontend from the same port). Local dev runs
// Vite with a proxy to the backend (vite.config.ts), so requests stay same-origin
// and the session cookie works there too.
const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "";

// The session is an HttpOnly cookie set by the server (AoN Sign-In). Every request also sends
// X-AoN-Request: 1, which the server's cross-site check accepts from SOP-Hub's own pages.
const BASE_HEADERS: Record<string, string> = { "X-AoN-Request": "1" };
const JSON_HEADERS: Record<string, string> = { ...BASE_HEADERS, "Content-Type": "application/json" };

async function handle<T>(res: Response): Promise<T> {
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    const msg = typeof body.error === "string" ? body.error : body.error ? JSON.stringify(body.error) : `Request failed: ${res.status}`;
    throw Object.assign(new Error(msg), { status: res.status, body });
  }
  if (res.status === 204) return undefined as T;
  return res.json();
}

function send<T>(method: string, path: string, body?: unknown): Promise<T> {
  return fetch(`${API_BASE_URL}${path}`, {
    method,
    credentials: "same-origin",
    headers: body !== undefined ? JSON_HEADERS : BASE_HEADERS,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  }).then((r) => handle<T>(r));
}

export const api = {
  base: API_BASE_URL,
  headers: BASE_HEADERS,

  post<T>(path: string, body?: unknown): Promise<T> {
    return send<T>("POST", path, body);
  },

  patch<T>(path: string, body?: unknown): Promise<T> {
    return send<T>("PATCH", path, body);
  },

  put<T>(path: string, body?: unknown): Promise<T> {
    return send<T>("PUT", path, body);
  },

  get<T>(path: string): Promise<T> {
    return send<T>("GET", path);
  },

  del<T>(path: string): Promise<T> {
    return send<T>("DELETE", path);
  },

  upload<T>(path: string, formData: FormData): Promise<T> {
    return fetch(`${API_BASE_URL}${path}`, {
      method: "POST",
      credentials: "same-origin",
      headers: BASE_HEADERS,
      body: formData,
    }).then((r) => handle<T>(r));
  },
};
