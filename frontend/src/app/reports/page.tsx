"use client";
import { useState } from "react";
import { download } from "@/lib/api";
import { useSession } from "@/lib/session";
import { Err, Page, btn } from "@/components/ui";

export default function Reports() {
  const { orgId } = useSession();
  const [err, setErr] = useState<string | null>(null);
  const get = (path: string, name: string) => async () => { setErr(null); try { await download(`/orgs/${orgId}${path}`, name); } catch (e: any) { setErr(e.message); } };
  return (
    <Page title="Reports" subtitle="Exports separate observed scanner data from SENTINEL X's estimated priority scores.">
      <Err message={err} />
      <div className="grid max-w-2xl gap-4 sm:grid-cols-2">
        <section className="rounded border border-line bg-panel p-4"><h2 className="font-medium">Executive PDF</h2><p className="my-2 text-muted">Posture counts, overdue work, KEV exposure and the ranked top priorities.</p><button className={btn} onClick={get("/reports/executive.pdf", "sentinelx-executive.pdf")}>Download PDF</button></section>
        <section className="rounded border border-line bg-panel p-4"><h2 className="font-medium">Findings CSV</h2><p className="my-2 text-muted">Ranked findings with score, evidence class and effective criticality. Formula-like cells are neutralized.</p><button className={btn} onClick={get("/reports/findings.csv", "sentinelx-findings.csv")}>Download CSV</button></section>
      </div>
    </Page>
  );
}
