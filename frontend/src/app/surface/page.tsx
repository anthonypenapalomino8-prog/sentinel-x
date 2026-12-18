"use client";
import { useState } from "react";
import { api } from "@/lib/api";
import { useSession } from "@/lib/session";
import { Empty, Err, Page, btn, btnPrimary } from "@/components/ui";
import { useOrgData } from "@/lib/hooks";

export default function Surface() {
  const { orgId, role } = useSession();
  const { data, error, reload } = useOrgData<any[]>("/scopes");
  const [f, setF] = useState({ domain: "", statement: "", authorization_confirmed: false, allow_private: false });
  const [err, setErr] = useState<string | null>(null); const [busy, setBusy] = useState<number | null>(null);
  const [result, setResult] = useState<any>(null); const [history, setHistory] = useState<any[]>([]);
  const call = async (fn: () => Promise<any>) => { setErr(null); try { return await fn(); } catch (e: any) { setErr(e.message); } };
  const assess = async (id: number) => { setBusy(id); const r = await call(() => api(`/orgs/${orgId}/scopes/${id}/assess`, { method: "POST", body: JSON.stringify({}) })); setBusy(null);
    if (r) { setResult(r); setHistory(await api(`/orgs/${orgId}/scopes/${id}/history`)); } };
  return (
    <Page title="Attack surface" subtitle="Safe, non-intrusive checks (DNS, a fixed list of TCP ports, TLS certificate) against domains you have explicitly registered as authorized. Nothing else can be assessed.">
      <Err message={error || err} />
      <div className="mb-8 overflow-x-auto rounded border border-line"><table className="w-full text-left"><thead className="bg-panel text-muted"><tr>{["Domain", "Status", "Private addresses", "Authorization", ""].map((h) => <th key={h} className="px-3 py-2 font-normal">{h}</th>)}</tr></thead>
        <tbody className="divide-y divide-line">{(data ?? []).map((s) => (
          <tr key={s.id}><td className="px-3 py-2">{s.domain}</td><td className="px-3 py-2">{s.active ? "Active" : "Deactivated"}</td><td className="px-3 py-2 text-muted">{s.allow_private ? "Allowed" : "Refused"}</td>
            <td className="max-w-xs truncate px-3 py-2 text-muted" title={s.statement}>{s.statement}</td>
            <td className="px-3 py-2 text-right">{s.active && <button className={btnPrimary} disabled={busy === s.id} onClick={() => assess(s.id)}>{busy === s.id ? "Assessing..." : "Assess now"}</button>}
              {role === "admin" && s.active && <button className={`${btn} ml-2`} onClick={async () => { await call(() => api(`/orgs/${orgId}/scopes/${s.id}/deactivate`, { method: "POST" })); reload(); }}>Deactivate</button>}</td></tr>))}
          {!data?.length && <tr><td colSpan={5} className="px-3 py-6 text-center text-muted">No authorized domains yet.</td></tr>}</tbody></table></div>

      {role === "admin" ? (
        <form className="mb-8 max-w-xl space-y-3" onSubmit={async (e) => { e.preventDefault(); const r = await call(() => api(`/orgs/${orgId}/scopes`, { method: "POST", body: JSON.stringify(f) })); if (r) { setF({ ...f, domain: "", statement: "", authorization_confirmed: false }); reload(); } }}>
          <h2 className="font-medium">Authorize a domain</h2>
          <input className="w-full" required placeholder="app.example.com" aria-label="Domain" value={f.domain} onChange={(e) => setF({ ...f, domain: e.target.value })} />
          <textarea className="w-full" required rows={2} minLength={20} aria-label="Authorization statement" placeholder="Authorization statement, e.g. I own this domain and authorize SENTINEL X to run safe checks against it." value={f.statement} onChange={(e) => setF({ ...f, statement: e.target.value })} />
          <label className="flex items-start gap-2 text-muted"><input type="checkbox" className="mt-1" checked={f.authorization_confirmed} onChange={(e) => setF({ ...f, authorization_confirmed: e.target.checked })} />I confirm I own this domain or am authorized to assess it. This is recorded in the audit log under my account.</label>
          <label className="flex items-start gap-2 text-muted"><input type="checkbox" className="mt-1" checked={f.allow_private} onChange={(e) => setF({ ...f, allow_private: e.target.checked })} />Allow private or loopback addresses (only for your own internal hosts)</label>
          <button className={btnPrimary} disabled={!f.authorization_confirmed}>Register authorization</button>
        </form>) : <p className="mb-8 text-muted">Only organization admins can register authorization for a domain.</p>}

      {result ? (
        <section aria-label="Latest assessment" className="space-y-4">
          <h2 className="font-medium">Latest assessment: {result.results.domain}</h2>
          <p className="text-muted">Resolved to {result.results.addresses.join(", ")}. {result.changes.baseline ? "First assessment, used as the baseline." : `Newly open: ${result.changes.opened.join(", ") || "none"}. Closed: ${result.changes.closed.join(", ") || "none"}.`}
            {" "}Findings: {Object.entries(result.findings).map(([k, v]) => `${v} ${k.replace("_", " ")}`).join(", ")}.</p>
          {result.results.open_ports.length ? <ul className="flex flex-wrap gap-2">{result.results.open_ports.map((p: any) => <li key={p.port} className="rounded border border-line px-2 py-1">{p.port} {p.service}</li>)}</ul> : <p className="text-muted">No allowlisted ports are open.</p>}
          {result.results.tls.filter((t: any) => t.not_after).map((t: any) => (
            <dl key={t.port} className="grid max-w-xl grid-cols-[9rem_1fr] gap-y-1 rounded border border-line p-3"><dt className="text-muted">TLS on port</dt><dd>{t.port} ({t.tls_version})</dd><dt className="text-muted">Subject</dt><dd className="break-all">{t.subject}</dd>
              <dt className="text-muted">Issuer</dt><dd className="break-all">{t.issuer}</dd><dt className="text-muted">Expires</dt><dd>{new Date(t.not_after).toLocaleDateString()} ({t.days_remaining} days)</dd><dt className="text-muted">Key</dt><dd>{t.key}</dd>
              <dt className="text-muted">Trusted chain</dt><dd className={t.verified ? "text-ok" : "text-warn"}>{t.verified ? "Yes" : `No: ${t.error ?? "unverified"}`}</dd></dl>))}
          {history.length > 1 && <p className="text-muted">{history.length} assessments on record for this domain; changes are shown against the previous one.</p>}
        </section>) : <Empty>Run an assessment to see open ports, TLS details and exposure changes.</Empty>}
    </Page>
  );
}
