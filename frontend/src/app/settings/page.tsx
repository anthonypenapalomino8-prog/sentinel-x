"use client";
import { useState } from "react";
import { api, logoutEverywhere, token } from "@/lib/api";
import { useSession } from "@/lib/session";
import { Err, Page, btn, btnPrimary } from "@/components/ui";
import { useOrgData } from "@/lib/hooks";

export default function Settings() {
  const { orgId, orgName, role, me } = useSession();
  const integ = useOrgData<any>("/integrations");
  const members = useOrgData<any[]>(role === "admin" ? "/members" : null);
  const jobs = useOrgData<any[]>("/scan-jobs");
  const ops = useOrgData<any>("/ops");
  const [mfa, setMfa] = useState<any>(null); const [mfaCode, setMfaCode] = useState(""); const [recovery, setRecovery] = useState<string[] | null>(null); const [mfaOn, setMfaOn] = useState<boolean>(!!me?.mfa_enabled);
  const [pw, setPw] = useState({ current_password: "", new_password: "" }); const [pwMsg, setPwMsg] = useState<string | null>(null);
  const [f, setF] = useState({ email: "", role: "viewer" }); const [err, setErr] = useState<string | null>(null);
  const call = async (fn: () => Promise<unknown>) => { setErr(null); try { await fn(); members.reload(); } catch (e: any) { setErr(e.message); } };
  return (
    <Page title="Settings" subtitle={`${orgName} · you are ${role} (${me?.email})`}>
      <Err message={err || integ.error} />
      <section className="mb-10"><h2 className="mb-1 font-medium">Scanner integrations</h2>
        <p className="mb-3 text-muted">Installed means the binary is on the server's tool path. Last run shows the most recent real execution for this organization.</p>
        <div className="overflow-x-auto rounded border border-line"><table className="w-full text-left"><thead className="bg-panel text-muted"><tr>{["Scanner", "Type", "Installed", "Last run", "Version", "Duration"].map((h) => <th key={h} className="px-3 py-2 font-normal">{h}</th>)}</tr></thead>
          <tbody className="divide-y divide-line">{(integ.data?.scanners ?? []).map((s: any) => (
            <tr key={s.scanner}><td className="px-3 py-2">{s.scanner}</td><td className="px-3 py-2 text-muted">{s.category}</td><td className={`px-3 py-2 ${s.installed ? "text-ok" : "text-warn"}`}>{s.installed ? "Yes" : "Not found"}</td>
              <td className="px-3 py-2">{s.last_status ? <span className={s.last_status === "success" ? "text-ok" : s.last_status === "skipped" ? "text-muted" : "text-crit"} title={s.last_error ?? ""}>{s.last_status}</span> : <span className="text-faint">never</span>}</td>
              <td className="px-3 py-2 text-muted">{s.last_version ?? "-"}</td><td className="px-3 py-2 text-muted">{s.last_duration_ms != null ? `${s.last_duration_ms} ms` : "-"}</td></tr>))}</tbody></table></div>
        {integ.data && <p className="mt-3 text-muted">Vulnerability intelligence: {integ.data.intel.cve_records} CVE records cached from {integ.data.intel.sources.join(", ")}. AI analyst provider: {integ.data.ai.provider}.</p>}
      </section>
      <section className="mb-10"><h2 className="mb-1 font-medium">Scanner reliability</h2>
        <p className="mb-3 text-muted">Measured from real executions in this organization. Skipped runs (no matching files) are excluded from averages and failure rates.</p>
        {!ops.data?.scanners.length ? <p className="text-muted">No executions recorded yet.</p> : (
          <div className="overflow-x-auto rounded border border-line"><table className="w-full text-left"><thead className="bg-panel text-muted"><tr>{["Scanner", "Runs", "Failed", "Skipped", "Average", "Failure rate"].map((h) => <th key={h} className="px-3 py-2 font-normal">{h}</th>)}</tr></thead>
            <tbody className="divide-y divide-line">{ops.data.scanners.map((s: any) => <tr key={s.scanner}><td className="px-3 py-2">{s.scanner}</td><td className="px-3 py-2">{s.runs}</td><td className={`px-3 py-2 ${s.failed + s.timeout ? "text-crit" : ""}`}>{s.failed + s.timeout}</td><td className="px-3 py-2 text-muted">{s.skipped}</td><td className="px-3 py-2 text-muted">{s.avg_ms} ms</td><td className="px-3 py-2">{(s.failure_rate * 100).toFixed(0)}%</td></tr>)}</tbody></table></div>)}
        {ops.data?.recent_failures.length > 0 && <ul className="mt-3 space-y-1 text-muted">{ops.data.recent_failures.slice(0, 5).map((f: any, i: number) => <li key={i}><span className="text-crit">{f.scanner}</span> {new Date(f.at).toLocaleString()}: {f.error.split("\n")[0]}</li>)}</ul>}
      </section>
      <section className="mb-10"><h2 className="mb-3 font-medium">Recent scan jobs</h2>
        {!jobs.data?.length ? <p className="text-muted">No scan jobs yet.</p> : <ul className="divide-y divide-line rounded border border-line">{jobs.data.slice(0, 8).map((j) => (
          <li key={j.id} className="flex flex-wrap gap-x-6 px-4 py-2"><span>Job {j.id}</span><span className={j.status === "done" ? "text-ok" : j.status === "failed" ? "text-crit" : "text-muted"}>{j.status}</span><span className="text-muted">{new Date(j.created_at).toLocaleString()}</span>{j.error && <span className="text-crit">{j.error}</span>}</li>))}</ul>}
      </section>
      <section className="mb-10 max-w-md"><h2 className="mb-3 font-medium">Account security</h2>
        <form className="space-y-2" onSubmit={async (e) => { e.preventDefault(); setPwMsg(null); setErr(null);
          try { const t: any = await api("/auth/change-password", { method: "POST", body: JSON.stringify(pw) }); token.set(t.access_token); setPw({ current_password: "", new_password: "" }); setPwMsg("Password changed. All other sessions were signed out."); } catch (e: any) { setErr(e.message); } }}>
          <input className="w-full" type="password" required autoComplete="current-password" aria-label="Current password" placeholder="Current password" value={pw.current_password} onChange={(e) => setPw({ ...pw, current_password: e.target.value })} />
          <input className="w-full" type="password" required minLength={12} autoComplete="new-password" aria-label="New password" placeholder="New password (12+ characters)" value={pw.new_password} onChange={(e) => setPw({ ...pw, new_password: e.target.value })} />
          <div className="flex items-center gap-3"><button className={btnPrimary}>Change password</button>
            <button type="button" className={btn} onClick={async () => { await logoutEverywhere(); window.location.href = "/login"; }}>Sign out everywhere</button></div>
          {pwMsg && <p className="text-ok">{pwMsg}</p>}
        </form></section>
      <section className="mb-10 max-w-md"><h2 className="mb-1 font-medium">Two-step verification</h2>
        <p className="mb-3 text-muted">Use an authenticator app (any TOTP app). Each code works once; recovery codes are shown a single time.</p>
        {recovery ? (<div className="space-y-2"><p className="text-ok">Two-step verification is on. Save these recovery codes now; they will not be shown again.</p>
          <pre className="rounded bg-panel p-3 text-sm">{recovery.join("\n")}</pre><button className={btn} onClick={() => setRecovery(null)}>I have saved them</button></div>)
          : mfaOn ? (<form className="space-y-2" onSubmit={async (e) => { e.preventDefault(); setErr(null); try { await api("/auth/mfa/disable", { method: "POST", body: JSON.stringify({ password: pw.current_password, code: mfaCode }) }); token.clear(); window.location.href = "/login"; } catch (x: any) { setErr(x.message); } }}>
            <p className="text-ok">Enabled.</p>
            <input className="w-full" type="password" required aria-label="Password to disable" placeholder="Password" value={pw.current_password} onChange={(e) => setPw({ ...pw, current_password: e.target.value })} />
            <input className="w-full" required aria-label="Code to disable" placeholder="Authenticator or recovery code" value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} />
            <button className={btn}>Disable two-step verification</button></form>)
          : mfa ? (<form className="space-y-2" onSubmit={async (e) => { e.preventDefault(); setErr(null); try { const r: any = await api("/auth/mfa/enable", { method: "POST", body: JSON.stringify({ code: mfaCode }) }); setRecovery(r.recovery_codes); setMfaOn(true); setMfa(null); setMfaCode(""); } catch (x: any) { setErr(x.message); } }}>
            <p className="text-muted">Add this key to your authenticator app, then enter the 6-digit code it shows.</p>
            <code className="block break-all rounded bg-panel p-2">{mfa.secret}</code><a className="break-all text-xs text-cyan hover:underline" href={mfa.otpauth_uri}>Open in authenticator app</a>
            <input className="w-full" required inputMode="numeric" autoComplete="one-time-code" aria-label="Verification code" placeholder="123456" value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} />
            <button className={btnPrimary}>Confirm and enable</button></form>)
          : <button className={btn} onClick={async () => { setErr(null); try { setMfa(await api("/auth/mfa/setup", { method: "POST" })); } catch (x: any) { setErr(x.message); } }}>Set up two-step verification</button>}
      </section>
      {role === "admin" && (
        <section><h2 className="mb-3 font-medium">Members</h2>
          <ul className="mb-4 divide-y divide-line rounded border border-line">{(members.data ?? []).map((m) => (
            <li key={m.user_id} className="flex items-center justify-between gap-4 px-4 py-2"><span>{m.email}</span>
              <select aria-label={`Role for ${m.email}`} value={m.role} onChange={(e) => call(() => api(`/orgs/${orgId}/members/${m.user_id}`, { method: "PATCH", body: JSON.stringify({ role: e.target.value }) }))}>{["admin", "analyst", "viewer"].map((r) => <option key={r}>{r}</option>)}</select></li>))}</ul>
          <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); call(() => api(`/orgs/${orgId}/members`, { method: "POST", body: JSON.stringify(f) })); setF({ ...f, email: "" }); }}>
            <label><span className="mb-1 block text-muted">Add an existing user by email</span><input required type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} /></label>
            <select aria-label="Role" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>{["viewer", "analyst", "admin"].map((r) => <option key={r}>{r}</option>)}</select>
            <button className={btnPrimary}>Add member</button></form>
          <p className="mt-2 text-muted">The person must have registered already; no invitation emails are sent.</p>
        </section>)}
    </Page>
  );
}
