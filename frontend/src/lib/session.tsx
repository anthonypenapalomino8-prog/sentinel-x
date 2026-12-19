"use client";
import { createContext, useContext, useEffect, useState } from "react";
import { usePathname, useRouter } from "next/navigation";
import { api, ApiError, token } from "./api";

export interface Me { id: number; email: string; mfa_enabled?: boolean; organizations: { id: number; name: string; role: string }[] }
interface Session { me: Me | null; orgId: number | null; orgName: string; role: string; logout: () => void }
const Ctx = createContext<Session>({ me: null, orgId: null, orgName: "", role: "viewer", logout: () => {} });
export const useSession = () => useContext(Ctx);

export function SessionProvider({ children }: { children: React.ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [ready, setReady] = useState(false);
  const router = useRouter();
  const path = usePathname();

  useEffect(() => {
    if (!token.get()) { setReady(true); if (path !== "/login" && path !== "/welcome") router.replace("/login"); return; }
    api<Me>("/auth/me").then(setMe).catch((e) => {
      if (e instanceof ApiError && e.status === 401) { token.clear(); router.replace("/login"); }
    }).finally(() => setReady(true));
  }, [path, router]);

  const org = me?.organizations[0];
  const logout = () => { token.clear(); setMe(null); router.replace("/login"); };
  if (!ready) return null;
  return <Ctx.Provider value={{ me, orgId: org?.id ?? null, orgName: org?.name ?? "", role: org?.role ?? "viewer", logout }}>{children}</Ctx.Provider>;
}
