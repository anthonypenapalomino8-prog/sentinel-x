"use client";
import Link from "next/link";
import { useState } from "react";
import { Empty, Err, Page } from "@/components/ui";
import { EVIDENCE_LABEL, SEVERITY_COLOR, useOrgData } from "@/lib/hooks";

const CRIT_COLOR: Record<string, string> = { critical: "#F0506E", high: "#F5A524", medium: "#8E7CF8", low: "#37D0E6" };

function RiskPath({ path, effective, own }: { path: string[]; effective: string; own?: string }) {
  return (
    <div className="flex flex-wrap items-center gap-1.5" aria-label={`Risk path: ${path.join(" to ")}`}>
      {path.map((n, i) => (
        <span key={n + i} className="flex items-center gap-1.5">
          <span className={`rounded border px-2 py-0.5 ${i === path.length - 1 && path.length > 1 ? "" : "border-line"}`}
            style={i === path.length - 1 && path.length > 1 ? { borderColor: CRIT_COLOR[effective], color: CRIT_COLOR[effective] } : undefined}>{n}</span>
          {i < path.length - 1 && <span className="text-faint" aria-hidden>{"\u2192"}</span>}
        </span>
      ))}
      {path.length > 1 && <span className="text-muted">inherits {effective} criticality</span>}
    </div>
  );
}

export default function Priorities() {
  const { data, error, loading } = useOrgData<any[]>("/risk/priorities");
  const [open, setOpen] = useState<number | null>(null);
  return (
    <Page title="Priorities" subtitle="Ranked by a SENTINEL X heuristic score (0-100), not CVSS. Every score lists the exact factors that produced it.">
      <Err message={error} />
      {loading ? <p className="text-muted">Calculating priorities...</p> : !data?.length ? <Empty>No open findings to prioritize.</Empty> : (
        <ol className="space-y-3">
          {data.map((p) => (
            <li key={p.finding_id} className="rounded border border-line bg-panel">
              <button className="flex w-full items-start gap-5 px-4 py-3 text-left" onClick={() => setOpen(open === p.finding_id ? null : p.finding_id)} aria-expanded={open === p.finding_id}>
                <div className="w-14 shrink-0"><div className="text-2xl font-semibold leading-none" style={{ color: SEVERITY_COLOR[p.risk_category] }}>{p.score}</div><div className="mt-1 text-xs capitalize text-muted">{p.risk_category}</div></div>
                <div className="min-w-0 flex-1 space-y-2">
                  <div className="font-medium">{p.title}</div>
                  <RiskPath path={p.criticality_path} effective={p.effective_criticality} />
                  <div className="text-muted">{EVIDENCE_LABEL[p.evidence_class]} · found by {p.scanner}{p.cve_id ? ` · ${p.cve_id}` : ""}</div>
                </div>
                <span className="text-muted">#{p.rank}</span>
              </button>
              {open === p.finding_id && (
                <div className="border-t border-line px-4 py-3">
                  <h3 className="mb-2 font-medium">Why this score</h3>
                  <ul className="list-disc space-y-1 pl-5 text-muted">{p.reasons.map((r: string) => <li key={r}>{r}</li>)}</ul>
                  {p.intel_sources && <p className="mt-3 text-muted">Intelligence sources: CVSS {p.intel_sources.cvss ?? "unknown"}, EPSS {p.intel_sources.epss ?? "unknown"}, KEV {p.intel_sources.kev ?? "unknown"}.</p>}
                  <p className="mt-3 text-faint">{p.notice}</p>
                  <Link href={`/findings?id=${p.finding_id}`} className="mt-3 inline-block text-cyan hover:underline">Open finding {p.finding_id}</Link>
                </div>
              )}
            </li>
          ))}
        </ol>
      )}
    </Page>
  );
}
