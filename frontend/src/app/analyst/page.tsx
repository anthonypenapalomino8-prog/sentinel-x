"use client";
import Link from "next/link";
import { useState } from "react";
import { api } from "@/lib/api";
import { useSession } from "@/lib/session";
import { Err, Page, btn, btnPrimary } from "@/components/ui";

const SUGGESTIONS = ["Which vulnerabilities should we fix first?", "Which critical assets are affected?", "Which dependencies require updates?", "How did our security posture change?"];

export default function Analyst() {
  const { orgId } = useSession();
  const [q, setQ] = useState(""); const [thread, setThread] = useState<any[]>([]); const [err, setErr] = useState<string | null>(null); const [busy, setBusy] = useState(false);
  const ask = async (question: string) => {
    setBusy(true); setErr(null);
    try { const r = await api(`/orgs/${orgId}/ai/ask`, { method: "POST", body: JSON.stringify({ question }) }); setThread((t) => [{ question, r }, ...t]); setQ(""); }
    catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  return (
    <Page title="AI analyst" subtitle="Answers use only findings stored in this organization. It cannot run queries, scans or fixes, and every suggested action needs a person's approval.">
      <Err message={err} />
      <form className="mb-3 flex gap-2" onSubmit={(e) => { e.preventDefault(); if (q.trim().length > 2) ask(q); }}>
        <input className="flex-1" aria-label="Question" placeholder="Ask about your findings, e.g. Why is finding 3 high priority?" value={q} onChange={(e) => setQ(e.target.value)} maxLength={500} />
        <button className={btnPrimary} disabled={busy}>{busy ? "Thinking..." : "Ask"}</button>
      </form>
      <div className="mb-8 flex flex-wrap gap-2">{SUGGESTIONS.map((s) => <button key={s} className={btn} onClick={() => ask(s)} disabled={busy}>{s}</button>)}</div>
      <div className="space-y-6">{thread.map((t, i) => (
        <article key={i} className="rounded border border-line bg-panel p-4">
          <h2 className="mb-2 font-medium">{t.question}</h2>
          <p className="whitespace-pre-wrap">{t.r.answer}</p>
          {t.r.grounding_warning && <p className="mt-2 text-warn">{t.r.grounding_warning}</p>}
          {t.r.citations.length > 0 && <p className="mt-3 text-muted">Evidence: {t.r.citations.map((c: number) => <Link key={c} className="mr-2 text-cyan hover:underline" href={`/findings?id=${c}`}>finding {c}</Link>)}</p>}
          {t.r.suggested_actions.length > 0 && <div className="mt-3"><p className="text-muted">Suggested actions (awaiting human approval, nothing was executed):</p><ul className="list-disc pl-5 text-muted">{t.r.suggested_actions.map((a: any, j: number) => <li key={j}>{a.action}</li>)}</ul></div>}
          <details className="mt-3 text-muted"><summary className="cursor-pointer">Limitations ({t.r.provider} provider)</summary><ul className="mt-1 list-disc pl-5">{t.r.limitations.map((l: string) => <li key={l}>{l}</li>)}</ul></details>
        </article>))}</div>
    </Page>
  );
}
