import { SEVERITY_COLOR } from "@/lib/hooks";

export function Dot({ level }: { level: string }) {
  return <span aria-hidden className="inline-block h-2 w-2 rounded-full" style={{ background: SEVERITY_COLOR[level] ?? "#5B6781" }} />;
}
export function Sev({ level }: { level: string }) {
  return <span className="inline-flex items-center gap-1.5"><Dot level={level} /><span className="capitalize">{level}</span></span>;
}
export function Page({ title, subtitle, children, actions }: { title: string; subtitle?: string; children: React.ReactNode; actions?: React.ReactNode }) {
  return (
    <div className="mx-auto max-w-6xl px-8 py-8">
      <div className="mb-6 flex items-end justify-between gap-4">
        <div><h1 className="text-xl font-semibold tracking-tight">{title}</h1>{subtitle && <p className="mt-1 max-w-2xl text-muted">{subtitle}</p>}</div>
        {actions}
      </div>
      {children}
    </div>
  );
}
export function Err({ message }: { message: string | null }) {
  return message ? <p role="alert" className="mb-4 rounded border border-crit/40 bg-crit/10 px-3 py-2 text-crit">{message}</p> : null;
}
export function Empty({ children }: { children: React.ReactNode }) {
  return <div className="rounded border border-dashed border-line px-6 py-10 text-center text-muted">{children}</div>;
}
export const btn = "rounded border border-line bg-raised px-3 py-1.5 text-ink hover:border-cyan disabled:opacity-50";
export const btnPrimary = "rounded bg-cyan px-3 py-1.5 font-medium text-bg hover:brightness-110 disabled:opacity-50";
