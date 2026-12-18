"use client";
import { useState } from "react";
import { api } from "@/lib/api";
import { useSession } from "@/lib/session";
import { Empty, Err, Page, btn } from "@/components/ui";
import { useOrgData } from "@/lib/hooks";

export default function Vulnerabilities() {
  const { orgId, role } = useSession();
  const [q, setQ] = useState("");
  const { data, error, loading, reload } = useOrgData<any[]>(`/vulnerabilities${q ? `?q=${encodeURIComponent(q)}` : ""}`);
  const [report, setReport] = useState<any>(null); const [err, setErr] = useState<string | null>(null); const [busy, setBusy] = useState(false);
  const refresh = async () => { setBusy(true); setErr(null); try { setReport(await api(`/orgs/${orgId}/intel/refresh`, { method: "POST" })); reload(); } catch (e: any) { setErr(e.message); } finally { setBusy(false); } };
  return (
    <Page title="Vulnerabilities" subtitle="CVEs found in your dependencies. Each intelligence value names its source and timestamp; missing data is shown as missing."
      actions={role === "admin" ? <button className={btn} onClick={refresh} disabled={busy}>{busy ? "Refreshing..." : "Refresh intelligence"}</button> : undefined}>
      <Err message={error || err} />
      {report && <p className="mb-4 text-muted">Refresh result: NVD {report.sources.nvd}, EPSS {report.sources.epss}, KEV {report.sources.kev}{report.errors.length ? ` (${report.errors.length} error${report.errors.length > 1 ? "s" : ""}, previously stored data was kept)` : ""}.</p>}
      <input className="mb-4 w-full max-w-sm" placeholder="Search CVE or package" aria-label="Search" value={q} onChange={(e) => setQ(e.target.value)} />
      {loading ? <p className="text-muted">Loading...</p> : !data?.length ? <Empty>No CVE-linked findings. Run pip-audit on a Python asset.</Empty> : (
        <div className="overflow-x-auto rounded border border-line"><table className="w-full text-left"><thead className="bg-panel text-muted"><tr>
          {["CVE", "Packages", "Fix", "CVSS", "EPSS", "CISA KEV", "Intel as of"].map((h) => <th key={h} className="px-3 py-2 font-normal">{h}</th>)}</tr></thead>
          <tbody className="divide-y divide-line">{data.map((v) => (
            <tr key={v.cve_id}><td className="px-3 py-2">{v.cve_id}</td><td className="px-3 py-2 text-muted">{v.packages.join(", ")}</td><td className="px-3 py-2 text-muted">{v.fixed_versions.join(", ") || "none"}</td>
              <td className="px-3 py-2">{v.intel?.cvss ?? <span className="text-faint">unknown</span>}</td><td className="px-3 py-2">{v.intel?.epss != null ? `${(v.intel.epss * 100).toFixed(1)}%` : <span className="text-faint">unknown</span>}</td>
              <td className="px-3 py-2">{v.intel?.in_kev == null ? <span className="text-faint">unknown</span> : v.intel.in_kev ? <span className="text-crit">Listed</span> : "Not listed"}</td>
              <td className="px-3 py-2 text-muted">{v.intel ? new Date(v.intel.fetched_at).toLocaleDateString() : "not fetched"}</td></tr>))}</tbody></table></div>)}
    </Page>
  );
}
