"use client";
import { Empty, Err, Page } from "@/components/ui";
import { useOrgData } from "@/lib/hooks";
import { useSession } from "@/lib/session";

export default function Audit() {
  const { role } = useSession();
  const { data, error, loading } = useOrgData<any[]>("/audit");
  return (
    <Page title="Audit log" subtitle="The 200 most recent security-relevant actions in this organization.">
      {role !== "admin" ? <Empty>Only organization admins can read the audit log.</Empty> : <>
        <Err message={error} />
        {loading ? <p className="text-muted">Loading...</p> : (
          <div className="overflow-x-auto rounded border border-line"><table className="w-full text-left"><thead className="bg-panel text-muted"><tr>{["When", "User", "Action", "Target"].map((h) => <th key={h} className="px-3 py-2 font-normal">{h}</th>)}</tr></thead>
            <tbody className="divide-y divide-line">{(data ?? []).map((e) => <tr key={e.id}><td className="px-3 py-2 text-muted">{new Date(e.at).toLocaleString()}</td><td className="px-3 py-2">{e.user_id ?? "system"}</td><td className="px-3 py-2">{e.action}</td><td className="px-3 py-2 text-muted">{e.target ?? ""}</td></tr>)}</tbody></table></div>)}
      </>}
    </Page>
  );
}
