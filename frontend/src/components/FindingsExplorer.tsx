"use client";
import { Suspense, useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";
import { api, apiPaged, download, upload } from "@/lib/api";
import { useSession } from "@/lib/session";
import { Empty, Err, Page, Sev, btn, btnPrimary } from "@/components/ui";
import { SEVERITY_ORDER } from "@/lib/hooks";
import { humanSize, pageRange, statusLabel, TRANSITIONS } from "@/lib/format";

const PAGE_SIZE = 50;

function Attachments({ findingId, canWrite }: { findingId: number; canWrite: boolean }) {
  const { orgId } = useSession();
  const [items, setItems] = useState<any[]>([]); const [err, setErr] = useState<string | null>(null);
  const load = useCallback(() => api(`/orgs/${orgId}/findings/${findingId}/attachments`).then(setItems).catch((e) => setErr(e.message)), [orgId, findingId]);
  useEffect(() => { load(); }, [load]);
  return (
    <div className="space-y-2 border-t border-line pt-3">
      <h3 className="font-medium">Evidence</h3>
      <Err message={err} />
      {items.length === 0 ? <p className="text-muted">No files attached.</p> : (
        <ul className="space-y-1">{items.map((a) => (
          <li key={a.id} className="flex items-center justify-between gap-2"><button className="truncate text-left text-cyan hover:underline" onClick={() => download(`/orgs/${orgId}/findings/${findingId}/attachments/${a.id}`, a.filename).catch((e) => setErr(e.message))}>{a.filename}</button>
            <span className="shrink-0 text-xs text-muted">{a.content_type} · {humanSize(a.size)}</span></li>))}</ul>)}
      {canWrite && <label className="block text-muted">Attach PNG, JPEG, PDF or text (max 2 MB)
        <input type="file" accept=".png,.jpg,.jpeg,.pdf,.txt,.log,image/png,image/jpeg,application/pdf,text/plain" className="mt-1 block w-full"
          onChange={async (e) => { const f = e.target.files?.[0]; e.target.value = ""; if (!f) return; setErr(null);
            try { await upload(`/orgs/${orgId}/findings/${findingId}/attachments`, f); load(); } catch (x: any) { setErr(x.message); } }} /></label>}
    </div>
  );
}

function Detail({ id, onChanged }: { id: number; onChanged: () => void }) {
  const { orgId, me, role } = useSession();
  const [d, setD] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState(""); const [comment, setComment] = useState(""); const [due, setDue] = useState("");
  const load = useCallback(() => api(`/orgs/${orgId}/findings/${id}`).then(setD).catch((e) => setError(e.message)), [orgId, id]);
  useEffect(() => { setD(null); setError(null); load(); }, [load]);
  const act = async (fn: () => Promise<unknown>) => { setError(null); try { await fn(); await load(); onChanged(); setComment(""); setStatus(""); } catch (e: any) { setError(e.message); } };
  if (!d) return <aside className="rounded border border-line p-4">{error ? <Err message={error} /> : <p className="text-muted">Loading...</p>}</aside>;
  const f = d.finding;
  const canWrite = role !== "viewer";
  return (
    <aside className="space-y-4 rounded border border-line bg-panel p-4" aria-label={`Finding ${f.id}`}>
      <div><div className="text-muted">Finding {f.id} · {f.scanner}{f.evidence?.also_detected_by?.length ? ` (also ${f.evidence.also_detected_by.join(", ")})` : ""}</div><h2 className="font-semibold">{f.title}</h2></div>
      <Err message={error} />
      <dl className="grid grid-cols-[7rem_1fr] gap-y-1">
        <dt className="text-muted">Severity</dt><dd><Sev level={f.severity} /></dd>
        <dt className="text-muted">Status</dt><dd className="capitalize">{statusLabel(f.status)}{d.overdue && <span className="ml-2 text-crit">overdue</span>}{f.verified_at && <span className="ml-2 text-ok">fix verified by rescan</span>}</dd>
        {f.file_path && <><dt className="text-muted">Location</dt><dd className="break-all">{f.file_path}{f.line ? `:${f.line}` : ""}</dd></>}
        {f.package && <><dt className="text-muted">Package</dt><dd>{f.package} {f.package_version}{f.fixed_version ? ` (fixed in ${f.fixed_version})` : ""}</dd></>}
        {(f.cve_id || f.category === "sca") && <><dt className="text-muted">Advisory</dt><dd className="break-all">{f.cve_id ?? f.rule_id}</dd></>}
        {f.evidence?.cvss != null && <><dt className="text-muted">CVSS</dt><dd>{f.evidence.cvss} <span className="text-muted">({f.evidence.cvss_source})</span></dd></>}
        <dt className="text-muted">Fix guidance</dt><dd className="break-words">{f.remediation ?? "None provided by the scanner"}</dd>
      </dl>
      {f.evidence?.snippet && <pre className="overflow-x-auto rounded bg-bg p-3 text-xs text-muted">{f.evidence.snippet}</pre>}
      {canWrite && <>
        <div className="space-y-2 border-t border-line pt-3">
          <h3 className="font-medium">Update status</h3>
          <div className="flex gap-2"><select aria-label="New status" value={status} onChange={(e) => setStatus(e.target.value)}><option value="">Choose...</option>{(TRANSITIONS[f.status] ?? []).map((s) => <option key={s} value={s}>{statusLabel(s)}</option>)}</select>
            <button className={btnPrimary} disabled={!status} onClick={() => act(() => api(`/orgs/${orgId}/findings/${id}/status`, { method: "PATCH", body: JSON.stringify({ status, comment: comment || null }) }))}>Save status</button></div>
          <textarea aria-label="Justification or comment" className="w-full" rows={2} placeholder="Comment (accepting risk or marking a false positive needs a 10+ character justification and an admin)" value={comment} onChange={(e) => setComment(e.target.value)} />
          <button className={btn} disabled={!comment} onClick={() => act(() => api(`/orgs/${orgId}/findings/${id}/comments`, { method: "POST", body: JSON.stringify({ text: comment }) }))}>Add comment only</button>
        </div>
        <div className="flex items-end gap-2 border-t border-line pt-3">
          <label className="flex-1"><span className="mb-1 block text-muted">Due date</span><input className="w-full" type="date" value={due} onChange={(e) => setDue(e.target.value)} /></label>
          <button className={btn} onClick={() => act(() => api(`/orgs/${orgId}/findings/${id}/assignment`, { method: "PATCH", body: JSON.stringify({ assignee_id: me?.id, due_date: due ? `${due}T00:00:00Z` : null }) }))}>Assign to me</button>
        </div></>}
      <Attachments findingId={id} canWrite={canWrite} />
      <div className="border-t border-line pt-3"><h3 className="mb-2 font-medium">History</h3>
        {d.history.length === 0 ? <p className="text-muted">No actions recorded yet.</p> : <ol className="space-y-1.5">{d.history.map((h: any, i: number) => (
          <li key={i} className="text-muted"><span className="text-ink">{h.kind === "status_change" ? `${statusLabel(h.from)} to ${statusLabel(h.to)}` : h.kind}</span> · {new Date(h.at).toLocaleString()}{h.comment ? ` · ${h.comment}` : ""}</li>))}</ol>}
      </div>
    </aside>
  );
}

function Inner({ title, subtitle, category, emptyHint }: { title: string; subtitle: string; category?: string; emptyHint: string }) {
  const { orgId } = useSession();
  const params = useSearchParams();
  const [sev, setSev] = useState(""); const [st, setSt] = useState(""); const [q, setQ] = useState(""); const [debounced, setDebounced] = useState("");
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState<{ items: any[]; total: number } | null>(null); const [error, setError] = useState<string | null>(null);
  const [sel, setSel] = useState<number | null>(params.get("id") ? Number(params.get("id")) : null);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => { clearTimeout(timer.current); timer.current = setTimeout(() => { setDebounced(q); setOffset(0); }, 300); return () => clearTimeout(timer.current); }, [q]);
  const load = useCallback(() => {
    if (!orgId) return;
    const qs = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(offset) });
    if (sev) qs.set("severity", sev); if (st) qs.set("status", st); if (category) qs.set("category", category); if (debounced) qs.set("q", debounced);
    apiPaged(`/orgs/${orgId}/findings?${qs}`).then((d) => { setData(d); setError(null); }).catch((e) => setError(e.message));
  }, [orgId, sev, st, category, debounced, offset]);
  useEffect(load, [load]);
  const filter = (set: (v: string) => void) => (e: React.ChangeEvent<HTMLSelectElement>) => { set(e.target.value); setOffset(0); };
  return (
    <Page title={title} subtitle={subtitle}>
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <input className="w-64" type="search" placeholder="Search title, file or package" aria-label="Search findings" value={q} onChange={(e) => setQ(e.target.value)} />
        <label className="flex items-center gap-2 text-muted">Severity<select value={sev} onChange={filter(setSev)}><option value="">All</option>{SEVERITY_ORDER.map((s) => <option key={s}>{s}</option>)}</select></label>
        <label className="flex items-center gap-2 text-muted">Status<select value={st} onChange={filter(setSt)}><option value="">All</option>{Object.keys(TRANSITIONS).map((s) => <option key={s} value={s}>{statusLabel(s)}</option>)}</select></label>
      </div>
      <Err message={error} />
      {!data ? <p className="text-muted">Loading findings...</p> : data.total === 0 ? <Empty>{debounced || sev || st ? "No findings match these filters." : emptyHint}</Empty> : (
        <div className={`grid gap-6 ${sel ? "lg:grid-cols-[1.2fr_1fr]" : ""}`}>
          <div>
            <div className="overflow-x-auto rounded border border-line"><table className="w-full text-left">
              <thead className="bg-panel text-muted"><tr><th className="px-3 py-2 font-normal">Severity</th><th className="px-3 py-2 font-normal">Finding</th><th className="px-3 py-2 font-normal">Scanner</th><th className="px-3 py-2 font-normal">Status</th></tr></thead>
              <tbody className="divide-y divide-line">{data.items.map((f) => (
                <tr key={f.id} onClick={() => setSel(f.id)} className={`cursor-pointer hover:bg-panel ${sel === f.id ? "bg-raised" : ""}`}>
                  <td className="px-3 py-2"><Sev level={f.severity} /></td>
                  <td className="px-3 py-2"><button className="text-left hover:text-cyan" onClick={() => setSel(f.id)}>{f.title}</button></td>
                  <td className="px-3 py-2 text-muted">{f.scanner}</td><td className="px-3 py-2 capitalize text-muted">{statusLabel(f.status)}</td></tr>))}</tbody></table></div>
            <nav aria-label="Pagination" className="mt-3 flex items-center justify-between text-muted">
              <span>{pageRange(offset, data.items.length, data.total)}</span>
              <span className="flex gap-2"><button className={btn} disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>Previous</button>
                <button className={btn} disabled={offset + PAGE_SIZE >= data.total} onClick={() => setOffset(offset + PAGE_SIZE)}>Next</button></span>
            </nav>
          </div>
          {sel && <Detail id={sel} onChanged={load} />}
        </div>)}
    </Page>
  );
}

export default function FindingsExplorer(props: { title: string; subtitle: string; category?: string; emptyHint: string }) {
  return <Suspense fallback={null}><Inner {...props} /></Suspense>;
}
