"use client";
import { useState } from "react";
import { useRouter } from "next/navigation";
import { api, token } from "@/lib/api";
import { Err, btnPrimary } from "@/components/ui";

export default function Login() {
  const router = useRouter();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [f, setF] = useState({ email: "", password: "", organization: "" });
  const [otp, setOtp] = useState(""); const [needOtp, setNeedOtp] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault(); setBusy(true); setError(null);
    try {
      if (mode === "register") await api("/auth/register", { method: "POST", body: JSON.stringify(f) });
      const t = await api<{ access_token: string }>("/auth/login", { method: "POST", body: JSON.stringify({ email: f.email, password: f.password, otp: otp || null }) });
      token.set(t.access_token);
      window.location.href = "/";
    } catch (err: any) {
      if (err.message === "mfa_required") { setNeedOtp(true); setError(null); } else setError(err.message);
      setBusy(false);
    }
  }
  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value });

  return (
    <div className="grid min-h-screen lg:grid-cols-[1.1fr_1fr]">
      <section className="hidden flex-col justify-between border-r border-line bg-panel p-12 lg:flex">
        <div className="text-base font-semibold tracking-wide">SENTINEL X</div>
        <div>
          <h1 className="max-w-md text-3xl font-semibold leading-tight tracking-tight">A vulnerability only matters as much as what it sits under.</h1>
          <p className="mt-4 max-w-md text-muted">SENTINEL X connects scanner findings to the assets they live in and the business services those assets support, then shows its reasoning for every priority.</p>
          <div className="mt-8 flex items-center gap-2 text-sm" aria-label="Example propagation path">
            <span className="rounded border border-line px-2 py-1">requests 2.19.0</span><span className="text-faint">in</span>
            <span className="rounded border border-line px-2 py-1">shop-api</span><span className="text-faint">supports</span>
            <span className="rounded border border-crit/50 px-2 py-1 text-crit">payments-service (critical)</span>
          </div>
        </div>
        <p className="text-xs text-faint">For authorized, defensive security work only.</p>
      </section>
      <section className="flex items-center justify-center p-8">
        <form onSubmit={submit} className="w-full max-w-sm space-y-4">
          <h2 className="text-lg font-semibold">{mode === "login" ? "Sign in" : "Create your organization"}</h2>
          <Err message={error} />
          <label className="block"><span className="mb-1 block text-muted">Email</span><input className="w-full" type="email" required value={f.email} onChange={set("email")} autoComplete="email" /></label>
          <label className="block"><span className="mb-1 block text-muted">Password{mode === "register" && " (12+ characters)"}</span><input className="w-full" type="password" required minLength={mode === "register" ? 12 : 1} value={f.password} onChange={set("password")} autoComplete={mode === "login" ? "current-password" : "new-password"} /></label>
          {needOtp && <label className="block"><span className="mb-1 block text-muted">Verification code (or a recovery code)</span><input className="w-full" required autoFocus inputMode="numeric" autoComplete="one-time-code" value={otp} onChange={(e) => setOtp(e.target.value)} /></label>}
          {mode === "register" && <label className="block"><span className="mb-1 block text-muted">Organization name</span><input className="w-full" required minLength={2} value={f.organization} onChange={set("organization")} /></label>}
          <button className={`${btnPrimary} w-full`} disabled={busy}>{busy ? "Working..." : mode === "login" ? "Sign in" : "Create organization"}</button>
          <button type="button" className="text-cyan hover:underline" onClick={() => { setMode(mode === "login" ? "register" : "login"); setError(null); }}>
            {mode === "login" ? "Create a new organization" : "I already have an account"}
          </button>
        </form>
      </section>
    </div>
  );
}
