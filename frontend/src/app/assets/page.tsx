"use client";
import { useState } from "react";
import { api, ApiError } from "@/lib/api";
import { useSession } from "@/lib/session";
import { Err, Page, btn, btnPrimary } from "@/components/ui";
import { useOrgData } from "@/lib/hooks";

const SCANNERS = ["bandit", "semgrep", "gitleaks", "pip-audit", "checkov", "trivy", "grype"];

export default function Assets() {
  const { orgId } = useSession();
  const { data, error, reload } = useOrgData<any[]>("/assets");
  const [form, setForm] = useState({ name: "", kind: "application", criticality: "medium", internet_exposed: false });
  const [scan, setScan] = useState({ asset: "", path: "", scanners: ["bandit", "pip-audit"] as string[] });
  const [rel, setRel] = useState({ source: "", target: "", relation: "supports" });
  const [msg, setMsg] = useState<string | null>(null); const [err, setErr] = useState<string | null>(null); const [busy, setBusy] = useState(false);
  const [results, setResults] = useState<any[]>([]);
  const run = async (fn: () => Promise<void>) => { setErr(null); setMsg(null); setBusy(true); try { await fn(); } catch (e) { setErr(e instanceof ApiError ? e.message : String(e)); } finally { setBusy(false); } };
  const post = (path: string, body: unknown) => api(`/orgs/${orgId}${path}`, { method: "POST", body: JSON.stringify(body) });

  return (
    <Page title="Assets and scans" subtitle="Scans only run on directories inside the server's authorized workspace root; anything else is refused and audited.">
      <Err message={error || err} />{msg && <p className="mb-4 text-ok">{msg}</p>}
      <div className="mb-8 overflow-x-auto rounded border border-line"><table className="w-full text-left"><thead className="bg-panel text-muted"><tr>
        {["Name", "Kind", "Criticality", "Exposed", "Owner"].map((h) => <th key={h} className="px-3 py-2 font-normal">{h}</th>)}</tr></thead>
        <tbody className="divide-y divide-line">{(data ?? []).map((a) => <tr key={a.id}><td className="px-3 py-2">{a.name}</td><td className="px-3 py-2 text-muted">{a.kind}</td><td className="px-3 py-2 capitalize">{a.criticality}</td><td className="px-3 py-2 text-muted">{a.internet_exposed ? "Internet" : "Internal"}</td><td className="px-3 py-2 text-muted">{a.owner ?? "-"}</td></tr>)}
        {!data?.length && <tr><td colSpan={5} className="px-3 py-6 text-center text-muted">No assets registered yet.</td></tr>}</tbody></table></div>
      <div className="grid gap-8 lg:grid-cols-3">
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); run(async () => { await post("/assets", form); setMsg(`Registered ${form.name}`); setForm({ ...form, name: "" }); reload(); }); }}>
          <h2 className="font-medium">Register asset</h2>
          <input className="w-full" required placeholder="Name" aria-label="Asset name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
          <select className="w-full" aria-label="Kind" value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}>{["application", "repository", "container", "infrastructure", "domain"].map((k) => <option key={k}>{k}</option>)}</select>
          <select className="w-full" aria-label="Business criticality" value={form.criticality} onChange={(e) => setForm({ ...form, criticality: e.target.value })}>{["low", "medium", "high", "critical"].map((k) => <option key={k}>{k}</option>)}</select>
          <label className="flex items-center gap-2 text-muted"><input type="checkbox" checked={form.internet_exposed} onChange={(e) => setForm({ ...form, internet_exposed: e.target.checked })} />Internet-exposed</label>
          <button className={btnPrimary} disabled={busy}>Register asset</button>
        </form>
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); run(async () => { await post("/relationships", { source_id: Number(rel.source), target_id: Number(rel.target), relation: rel.relation }); setMsg("Relationship created"); }); }}>
          <h2 className="font-medium">Link assets</h2>
          <select className="w-full" aria-label="Source asset" required value={rel.source} onChange={(e) => setRel({ ...rel, source: e.target.value })}><option value="">Source...</option>{(data ?? []).map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select>
          <select className="w-full" aria-label="Relation" value={rel.relation} onChange={(e) => setRel({ ...rel, relation: e.target.value })}>{["supports", "runs", "deployed_in", "contains"].map((k) => <option key={k}>{k}</option>)}</select>
          <select className="w-full" aria-label="Target asset" required value={rel.target} onChange={(e) => setRel({ ...rel, target: e.target.value })}><option value="">Target...</option>{(data ?? []).map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select>
          <p className="text-muted">Risk flows from source to target: a source inherits the highest criticality it feeds into.</p>
          <button className={btn} disabled={busy}>Create link</button>
        </form>
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); run(async () => {
            const j: any = await post(`/assets/${scan.asset}/scan-jobs`, { path: scan.path, scanners: scan.scanners });
            setMsg(`Scan queued (job ${j.job_id}). You can keep working; results appear here when it finishes.`);
            for (;;) {
              await new Promise((r) => setTimeout(r, 1500));
              const st: any = await api(`/orgs/${orgId}/scan-jobs/${j.job_id}`);
              if (st.status === "failed") throw new Error(st.error ?? "Scan failed");
              if (st.status === "done") { setResults(st.result.executions); setMsg("Scan finished"); break; }
              setMsg(`Scan ${st.status}...`);
            }
          }); }}>
          <h2 className="font-medium">Run scan</h2>
          <select className="w-full" aria-label="Asset to scan" required value={scan.asset} onChange={(e) => setScan({ ...scan, asset: e.target.value })}><option value="">Asset...</option>{(data ?? []).filter((a) => ["application", "repository"].includes(a.kind)).map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select>
          <input className="w-full" required placeholder="Workspace path" aria-label="Workspace path" value={scan.path} onChange={(e) => setScan({ ...scan, path: e.target.value })} />
          <div className="flex flex-wrap gap-x-4 gap-y-1 text-muted">{SCANNERS.map((s) => <label key={s} className="flex items-center gap-1.5"><input type="checkbox" checked={scan.scanners.includes(s)} onChange={(e) => setScan({ ...scan, scanners: e.target.checked ? [...scan.scanners, s] : scan.scanners.filter((x) => x !== s) })} />{s}</label>)}</div>
          <button className={btnPrimary} disabled={busy || !scan.scanners.length}>{busy ? "Scanning..." : "Run scan"}</button>
          <p className="text-muted">Runs in the background. Semgrep can take over a minute on small servers; Grype needs its vulnerability database and reports a visible failure when it cannot download it.</p>
        </form>
      </div>
      {results.length > 0 && <section className="mt-8"><h2 className="mb-2 font-medium">Last scan: before and after</h2><ul className="divide-y divide-line rounded border border-line">{results.map((r) => (
        <li key={r.scanner} className="flex flex-wrap gap-x-6 px-4 py-2"><span className="w-24">{r.scanner}</span><span className={r.status === "success" ? "text-ok" : r.status === "skipped" ? "text-muted" : "text-crit"}>{r.status}</span>
          <span className="text-muted">{r.duration_ms} ms</span>{r.error && <span className={r.status === "skipped" ? "text-muted" : "text-crit"}>{String(r.error).split("\n")[0].slice(0, 160)}</span>}
          <span className="text-muted">{Object.entries(r.summary ?? {}).map(([k, v]) => `${v} ${k.replace("_", " ")}`).join(", ")}</span></li>))}</ul></section>}
    </Page>
  );
}
