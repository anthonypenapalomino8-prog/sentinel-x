import Link from "next/link";

const FEATURES = [
  ["Findings you can trace", "Every finding keeps its scanner, file and line, a redacted snippet and the exact tool version that produced it. Secrets are never stored."],
  ["Priority with its reasoning", "A 0-100 heuristic score, never presented as CVSS, lists each factor: severity, EPSS, CISA KEV, asset criticality, exposure and confidence."],
  ["Risk that follows your architecture", "A library bug in a low-value service that supports a payment system inherits the payment system's criticality, and the path is shown."],
  ["Fixes you can prove", "Mark a finding remediated, rescan, and SENTINEL X records whether the scanner no longer detects it or reopens the finding."],
  ["Authorized attack surface only", "External checks run only on domains an admin has attested to, with a closed port list, rate limits and audit logging."],
  ["An analyst that cites its sources", "Answers use only your stored findings, cite finding IDs, drop any citation it cannot ground, and never run changes by itself."],
] as const;

export default function Welcome() {
  return (
    <div className="mx-auto max-w-5xl px-8 py-16">
      <header className="flex items-center justify-between"><span className="text-base font-semibold tracking-wide">SENTINEL X</span><Link href="/login" className="text-cyan hover:underline">Sign in</Link></header>
      <section className="py-20">
        <h1 className="max-w-3xl text-5xl font-semibold leading-tight tracking-tight">Know which vulnerability to fix first, and why.</h1>
        <p className="mt-6 max-w-2xl text-lg text-muted">SENTINEL X collects results from real security scanners, connects them to the assets and business services they affect, and ranks remediation with reasoning you can inspect.</p>
        <Link href="/login" className="mt-8 inline-block rounded bg-cyan px-5 py-2.5 font-medium text-bg hover:brightness-110">Create your organization</Link>
        <p className="mt-3 text-sm text-faint">For authorized, defensive security work. Open source.</p>
      </section>
      <section className="grid gap-x-12 gap-y-8 border-t border-line pt-12 md:grid-cols-2">
        {FEATURES.map(([t, d]) => <div key={t}><h2 className="font-medium">{t}</h2><p className="mt-1 text-muted">{d}</p></div>)}
      </section>
    </div>
  );
}
