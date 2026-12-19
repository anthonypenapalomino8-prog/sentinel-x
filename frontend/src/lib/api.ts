const BASE = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";
const KEY = "sentinelx.token";

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

export const token = {
  get: () => (typeof window === "undefined" ? null : window.sessionStorage.getItem(KEY)),
  set: (t: string) => window.sessionStorage.setItem(KEY, t),
  clear: () => window.sessionStorage.removeItem(KEY),
};

async function request(path: string, init: RequestInit = {}): Promise<Response> {
  const t = token.get();
  const res = await fetch(`${BASE}${path}`, {
    ...init,
    headers: { ...(init.body instanceof FormData ? {} : { "Content-Type": "application/json" }), ...(t ? { Authorization: `Bearer ${t}` } : {}), ...(init.headers ?? {}) },
  });
  if (!res.ok) {
    if (res.status === 401 && t && typeof window !== "undefined" && !path.startsWith("/auth/login") && !path.startsWith("/auth/change-password")) {
      token.clear(); window.location.href = "/login";  // expired or revoked session
    }
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail ?? body);
    } catch { /* non-JSON error body */ }
    throw new ApiError(res.status, detail);
  }
  return res;
}

export async function api<T = any>(path: string, init: RequestInit = {}): Promise<T> {
  return (await request(path, init)).json();
}

export async function download(path: string, filename: string): Promise<void> {
  const blob = await (await request(path)).blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}

export async function logoutEverywhere(): Promise<void> {
  await request("/auth/logout-all", { method: "POST" });
  token.clear();
}

export async function apiPaged<T = any>(path: string): Promise<{ items: T[]; total: number }> {
  const res = await request(path);
  return { items: await res.json(), total: Number(res.headers.get("X-Total-Count") ?? 0) };
}

export async function upload<T = any>(path: string, file: File): Promise<T> {
  const body = new FormData();
  body.append("file", file);
  return (await request(path, { method: "POST", body })).json();
}
