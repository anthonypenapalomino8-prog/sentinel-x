"use client";
import Link from "next/link";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Empty, Err, Page } from "@/components/ui";
import { SEVERITY_COLOR, SEVERITY_ORDER, useOrgData } from "@/lib/hooks";

export default function Overview() {
  const { data, error, loading } = useOrgData<any>("/dashboard");
  if (loading) return <Page title="Overview"><p className="text-muted">Loading posture data...</p></Page>;
  if (error || !data) return <Page title="Overview"><Err message={error} /></Page>;
  const o = data.observed;
  const sev: Record<string, number> = o.open_by_severity;
  const total = o.findings_open;
  if (o.assets === 0 || o.findings_total === 0)
    return <Page title="Overview"><Empty><p className="mb-2 text-ink">No scan data yet.</p><p>Register an asset and run a scan under <Link className="text-cyan hover:underline" href="/assets">Assets and scans</Link>.</p></Empty></Page>;
  return (
    <Page title="Overview" subtitle="What scanners observed, kept separate from SENTINEL X's estimated priorities.">
      <section aria-label="Open findings by severity">
        <p className="text-2xl font-semibold tracking-tight">{total} open finding{total === 1 ? "" : "s"} across {o.assets} asset{o.assets === 1 ? "" : "s"}</p>
        <div className="mt-4 flex h-3 w-full overflow-hidden rounded bg-raised" role="img" aria-label={SEVERITY_ORDER.map((s) => `${sev[s] ?? 0} ${s}`).join(", ")}>
          {SEVERITY_ORDER.map((s) => (sev[s] ? <div key={s} style={{ width: `${(sev[s] / Math.max(total, 1)) * 100}%`, background: SEVERITY_COLOR[s] }} /> : null))}
        </div>
        <ul className="mt-3 flex flex-wrap gap-x-6 gap-y-1 text-muted">
          {SEVERITY_ORDER.filter((s) => sev[s]).map((s) => <li key={s}><span className="mr-2 inline-block h-2 w-2 rounded-full" style={{ background: SEVERITY_COLOR[s] }} /><span className="text-ink">{sev[s]}</span> {s}</li>)}
        </ul>
      </section>

      <div className="mt-10 grid gap-10 lg:grid-cols-[1.6fr_1fr]">
        <section aria-label="Open findings over time">
          <h2 className="mb-3 font-medium">Open findings over time</h2>
          {data.trend.length < 2 ? <p className="text-muted">History appears after at least two scans or status changes.</p> : (
            <div className="h-60"><ResponsiveContainer><LineChart data={data.trend.map((t: any) => ({ at: new Date(t.at).toLocaleString(), open: t.open_total }))}>
              <CartesianGrid stroke="#1F2A42" vertical={false} /><XAxis dataKey="at" hide /><YAxis allowDecimals={false} stroke="#5B6781" width={32} />
              <Tooltip contentStyle={{ background: "#0E1526", border: "1px solid #1F2A42" }} /><Line type="stepAfter" dataKey="open" stroke="#37D0E6" strokeWidth={2} dot={false} />
            </LineChart></ResponsiveContainer></div>)}
        </section>
        <section aria-label="Observed counts">
          <h2 className="mb-3 font-medium">Observed</h2>
          <dl className="divide-y divide-line">
            {[["Overdue remediation", o.overdue], ["CVEs listed in CISA KEV", o.kev_listed_cves], ["CVEs without intelligence", o.cves_without_intel],
              ["Remediated", o.remediated], ["Remediated and verified by rescan", o.remediated_verified]].map(([k, v]) => (
              <div key={k as string} className="flex justify-between py-2"><dt className="text-muted">{k}</dt><dd>{v as number}</dd></div>))}
          </dl>
          {o.cves_without_intel > 0 && <p className="mt-3 text-muted">Refresh intelligence under <Link href="/vulnerabilities" className="text-cyan hover:underline">Vulnerabilities</Link> so scores can use EPSS and KEV.</p>}
        </section>
      </div>

      <section className="mt-10" aria-label="Estimated priorities">
        <div className="mb-3 flex items-baseline justify-between"><h2 className="font-medium">Estimated top priorities</h2><Link className="text-cyan hover:underline" href="/priorities">See reasoning</Link></div>
        <p className="mb-3 text-muted">{data.estimated.note}</p>
        <ol className="divide-y divide-line rounded border border-line">
          {data.estimated.top_priorities.map((p: any) => (
            <li key={p.finding_id} className="flex items-center gap-4 px-4 py-2.5"><span className="w-10 text-lg font-semibold" style={{ color: SEVERITY_COLOR[p.risk_category] }}>{p.score}</span>
              <span className="min-w-0 flex-1 truncate">{p.title}</span><span className="text-muted">{p.asset}</span></li>))}
        </ol>
      </section>
    </Page>
  );
}
