"use client";
import { Suspense, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { api } from "@/lib/api";
import { useSession } from "@/lib/session";
import { Empty, Err, Page, Sev, btn, btnPrimary } from "@/components/ui";
import { SEVERITY_ORDER, useOrgData } from "@/lib/hooks";

const TRANSITIONS: Record<string, string[]> = {
  open: ["acknowledged", "in_progress", "remediated", "accepted_risk", "false_positive"],
  reopened: ["acknowledged", "in_progress", "remediated", "accepted_risk", "false_positive"],
  acknowledged: ["in_progress", "remediated", "accepted_risk", "false_positive"],
  in_progress: ["acknowledged", "remediated", "accepted_risk", "false_positive"],
  remediated: ["reopened"], accepted_risk: ["reopened"], false_positive: ["reopened"],
};
const label = (s: string) => s.replace("_", " ");

function Detail({ id, onChanged }: { id: number; onChanged: () => void }) {
  const { orgId, me } = useSession();
  const [d, setD] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState(""); const [comment, setComment] = useState(""); const [due, setDue] = useState("");
  const load = () => api(`/orgs/${orgId}/findings/${id}`).then(setD).catch((e) => setError(e.message));
  useEffect(() => { setD(null); setError(null); load(); }, [id, orgId]); // eslint-disable-line react-hooks/exhaustive-deps
  const act = async (fn: () => Promise<unknown>) => { setError(null); try { await fn(); await load(); onChanged(); setComment(""); setStatus(""); } catch (e: any) { setError(e.message); } };
  if (!d) return <aside className="rounded border border-line p-4">{error ? <Err message={error} /> : <p className="text-muted">Loading...</p>}</aside>;
  const f = d.finding;
  return (
    <aside className="space-y-4 rounded border border-line bg-panel p-4" aria-label={`Finding ${f.id}`}>
      <div><div className="text-muted">Finding {f.id} · {f.scanner}</div><h2 className="font-semibold">{f.title}</h2></div>
      <Err message={error} />
      <dl className="grid grid-cols-[7rem_1fr] gap-y-1">
        <dt className="text-muted">Severity</dt><dd><Sev level={f.severity} /></dd>
        <dt className="text-muted">Status</dt><dd className="capitalize">{label(f.status)}{d.overdue && <span className="ml-2 text-crit">overdue</span>}{f.verified_at && <span className="ml-2 text-ok">fix verified by rescan</span>}</dd>
        {f.file_path && <><dt className="text-muted">Location</dt><dd className="break-all">{f.file_path}{f.line ? `:${f.line}` : ""}</dd></>}
        {f.package && <><dt className="text-muted">Package</dt><dd>{f.package} {f.package_version}{f.fixed_version ? ` (fixed in ${f.fixed_version})` : ""}</dd></>}
        {f.cve_id && <><dt className="text-muted">CVE</dt><dd>{f.cve_id}</dd></>}
        <dt className="text-muted">Fix guidance</dt><dd className="break-words">{f.remediation ?? "None provided by the scanner"}</dd>
      </dl>
      {f.evidence?.snippet && <pre className="overflow-x-auto rounded bg-bg p-3 text-xs text-muted">{f.evidence.snippet}</pre>}
      <div className="space-y-2 border-t border-line pt-3">
        <h3 className="font-medium">Update status</h3>
        <div className="flex gap-2"><select aria-label="New status" value={status} onChange={(e) => setStatus(e.target.value)}><option value="">Choose...</option>{(TRANSITIONS[f.status] ?? []).map((s) => <option key={s} value={s}>{label(s)}</option>)}</select>
          <button className={btnPrimary} disabled={!status} onClick={() => act(() => api(`/orgs/${orgId}/findings/${id}/status`, { method: "PATCH", body: JSON.stringify({ status, comment: comment || null }) }))}>Save status</button></div>
        <textarea aria-label="Justification or comment" className="w-full" rows={2} placeholder="Comment (a 10+ character justification and admin role are required to accept risk or mark a false positive)" value={comment} onChange={(e) => setComment(e.target.value)} />
        <button className={btn} disabled={!comment} onClick={() => act(() => api(`/orgs/${orgId}/findings/${id}/comments`, { method: "POST", body: JSON.stringify({ text: comment }) }))}>Add comment only</button>
      </div>
      <div className="flex items-end gap-2 border-t border-line pt-3">
        <label className="flex-1"><span className="mb-1 block text-muted">Due date</span><input className="w-full" type="date" value={due} onChange={(e) => setDue(e.target.value)} /></label>
        <button className={btn} onClick={() => act(() => api(`/orgs/${orgId}/findings/${id}/assignment`, { method: "PATCH", body: JSON.stringify({ assignee_id: me?.id, due_date: due ? `${due}T00:00:00Z` : null }) }))}>Assign to me</button>
      </div>
      <div className="border-t border-line pt-3"><h3 className="mb-2 font-medium">History</h3>
        {d.history.length === 0 ? <p className="text-muted">No actions recorded yet.</p> : <ol className="space-y-1.5">{d.history.map((h: any, i: number) => (
          <li key={i} className="text-muted"><span className="text-ink">{h.kind === "status_change" ? `${label(h.from)} to ${label(h.to)}` : h.kind}</span> · {new Date(h.at).toLocaleString()}{h.comment ? ` · ${h.comment}` : ""}</li>))}</ol>}
      </div>
    </aside>
  );
}

function Inner() {
  const params = useSearchParams();
  const [sev, setSev] = useState("");
  const { data, error, loading, reload } = useOrgData<any[]>(`/findings${sev ? `?severity=${sev}` : ""}`);
  const [sel, setSel] = useState<number | null>(params.get("id") ? Number(params.get("id")) : null);
  return (
    <Page title="Findings" subtitle="Every finding keeps its scanner, location, redacted evidence and full remediation history."
      actions={<label className="flex items-center gap-2 text-muted">Severity<select value={sev} onChange={(e) => setSev(e.target.value)}><option value="">All</option>{SEVERITY_ORDER.map((s) => <option key={s}>{s}</option>)}</select></label>}>
      <Err message={error} />
      {loading ? <p className="text-muted">Loading findings...</p> : !data?.length ? <Empty>No findings match. Run a scan under Assets and scans.</Empty> : (
        <div className={`grid gap-6 ${sel ? "lg:grid-cols-[1.2fr_1fr]" : ""}`}>
          <div className="overflow-x-auto rounded border border-line"><table className="w-full text-left">
            <thead className="bg-panel text-muted"><tr><th className="px-3 py-2 font-normal">Severity</th><th className="px-3 py-2 font-normal">Finding</th><th className="px-3 py-2 font-normal">Scanner</th><th className="px-3 py-2 font-normal">Status</th></tr></thead>
            <tbody className="divide-y divide-line">{data.map((f) => (
              <tr key={f.id} onClick={() => setSel(f.id)} className={`cursor-pointer hover:bg-panel ${sel === f.id ? "bg-raised" : ""}`}>
                <td className="px-3 py-2"><Sev level={f.severity} /></td>
                <td className="px-3 py-2"><button className="text-left hover:text-cyan" onClick={() => setSel(f.id)}>{f.title}</button></td>
                <td className="px-3 py-2 text-muted">{f.scanner}</td><td className="px-3 py-2 capitalize text-muted">{label(f.status)}</td></tr>))}</tbody></table></div>
          {sel && <Detail id={sel} onChanged={reload} />}
        </div>)}
    </Page>
  );
}
export default function Findings() { return <Suspense fallback={null}><Inner /></Suspense>; }
