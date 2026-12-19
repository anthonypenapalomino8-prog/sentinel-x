"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useSession } from "@/lib/session";

const NAV = [
  ["/", "Overview"], ["/priorities", "Priorities"], ["/graph", "Risk graph"], ["/projects", "Projects"], ["/assets", "Assets and scans"],
  ["/findings", "All findings"], ["/code", "Code security"], ["/dependencies", "Dependencies"], ["/infrastructure", "Infrastructure"], ["/vulnerabilities", "Vulnerabilities"],
  ["/sbom", "SBOM explorer"], ["/surface", "Attack surface"], ["/analyst", "AI analyst"], ["/reports", "Reports"], ["/audit", "Audit log"], ["/settings", "Settings"],
] as const;

export default function Shell({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  const { me, orgName, role, logout } = useSession();
  if (path === "/login" || path === "/welcome") return <>{children}</>;
  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 flex h-screen w-56 shrink-0 flex-col border-r border-line bg-panel px-3 py-5">
        <div className="mb-6 px-2"><div className="text-base font-semibold tracking-wide">SENTINEL X</div><div className="text-xs text-faint">Vulnerability management</div></div>
        <nav aria-label="Main" className="flex flex-1 flex-col gap-0.5 overflow-y-auto">
          {NAV.map(([href, label]) => {
            const active = href === "/" ? path === "/" : path.startsWith(href);
            return <Link key={href} href={href} aria-current={active ? "page" : undefined}
              className={`rounded px-2 py-1.5 ${active ? "bg-raised text-ink shadow-[inset_2px_0_0_#37D0E6]" : "text-muted hover:text-ink"}`}>{label}</Link>;
          })}
        </nav>
        <div className="border-t border-line px-2 pt-3 text-xs text-muted">
          <div className="truncate text-ink">{orgName || "No organization"}</div>
          <div className="truncate">{me?.email} ({role})</div>
          <button onClick={logout} className="mt-2 text-cyan hover:underline">Sign out</button>
        </div>
      </aside>
      <main className="min-w-0 flex-1">{children}</main>
    </div>
  );
}
