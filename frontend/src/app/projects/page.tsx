"use client";
import { useState } from "react";
import Link from "next/link";
import { api } from "@/lib/api";
import { useSession } from "@/lib/session";
import { Empty, Err, Page, btn, btnPrimary } from "@/components/ui";
import { SEVERITY_COLOR, useOrgData } from "@/lib/hooks";

function AssetRow({ a, projects, onMove }: { a: any; projects: any[]; onMove: (assetId: number, projectId: number | null) => void }) {
  return (
    <li className="flex items-center justify-between gap-3 px-4 py-2">
      <span className="min-w-0 truncate">{a.name} <span className="text-muted">· {a.kind} · {a.criticality}</span></span>
      <select aria-label={`Project for ${a.name}`} value="" onChange={(e) => onMove(a.id, e.target.value === "none" ? null : Number(e.target.value))}>
        <option value="">Move to...</option><option value="none">No project</option>{projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
    </li>
  );
}

export default function Projects() {
  const { orgId, role } = useSession();
  const { data, error, loading, reload } = useOrgData<any>("/projects");
  const [f, setF] = useState({ name: "", description: "" }); const [err, setErr] = useState<string | null>(null);
  const call = async (fn: () => Promise<unknown>) => { setErr(null); try { await fn(); reload(); } catch (e: any) { setErr(e.message); } };
  const move = (assetId: number, projectId: number | null) => call(() => api(`/orgs/${orgId}/assets/${assetId}/project`, { method: "PATCH", body: JSON.stringify({ project_id: projectId }) }));
  const canWrite = role !== "viewer";
  const Header = ({ p }: { p: any }) => (
    <div className="flex flex-wrap items-baseline justify-between gap-2 px-4 py-3">
      <div><h2 className="font-medium">{p.name}</h2>{p.description && <p className="text-muted">{p.description}</p>}</div>
      <div className="text-right text-muted">{p.assets.length} asset{p.assets.length === 1 ? "" : "s"} · {p.open_findings} open finding{p.open_findings === 1 ? "" : "s"}
        {p.top_score != null && <> · highest estimate <span style={{ color: SEVERITY_COLOR[p.top_category] }}>{p.top_score} ({p.top_category})</span></>}</div>
    </div>);
  return (
    <Page title="Projects" subtitle="Group assets by product or team to see where risk concentrates.">
      <Err message={error || err} />
      {canWrite && (
        <form className="mb-8 flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); call(async () => { await api(`/orgs/${orgId}/projects`, { method: "POST", body: JSON.stringify(f) }); setF({ name: "", description: "" }); }); }}>
          <label><span className="mb-1 block text-muted">New project</span><input required maxLength={120} value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="Storefront" /></label>
          <label className="min-w-64 flex-1"><span className="mb-1 block text-muted">Description (optional)</span><input className="w-full" maxLength={500} value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></label>
          <button className={btnPrimary}>Create project</button>
        </form>)}
      {loading ? <p className="text-muted">Loading projects...</p> : !data ? null : (
        <div className="space-y-5">
          {data.projects.length === 0 && data.unassigned.assets.length === 0 && <Empty>No projects or assets yet. Register assets under <Link className="text-cyan hover:underline" href="/assets">Assets and scans</Link>.</Empty>}
          {data.projects.map((p: any) => (
            <section key={p.id} className="rounded border border-line bg-panel"><Header p={p} />
              {p.assets.length > 0 ? <ul className="divide-y divide-line border-t border-line">{p.assets.map((a: any) => canWrite ? <AssetRow key={a.id} a={a} projects={data.projects} onMove={move} /> : <li key={a.id} className="px-4 py-2">{a.name}</li>)}</ul> : <p className="border-t border-line px-4 py-3 text-muted">No assets assigned yet.</p>}
            </section>))}
          {data.unassigned.assets.length > 0 && (
            <section className="rounded border border-dashed border-line"><Header p={{ name: "Unassigned assets", description: null, ...data.unassigned }} />
              <ul className="divide-y divide-line border-t border-line">{data.unassigned.assets.map((a: any) => canWrite ? <AssetRow key={a.id} a={a} projects={data.projects} onMove={move} /> : <li key={a.id} className="px-4 py-2">{a.name}</li>)}</ul></section>)}
        </div>)}
    </Page>
  );
}
