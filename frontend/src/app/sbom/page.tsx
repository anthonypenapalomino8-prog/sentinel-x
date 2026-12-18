"use client";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { useSession } from "@/lib/session";
import { Empty, Err, Page, btn, btnPrimary } from "@/components/ui";
import { useOrgData } from "@/lib/hooks";

export default function Sbom() {
  const { orgId } = useSession();
  const { data: assets } = useOrgData<any[]>("/assets");
  const [asset, setAsset] = useState(""); const [path, setPath] = useState("");
  const [doc, setDoc] = useState<any>(null); const [err, setErr] = useState<string | null>(null); const [busy, setBusy] = useState(false);
  const [q, setQ] = useState("");
  useEffect(() => { setDoc(null); setErr(null); if (!asset) return;
    api(`/orgs/${orgId}/assets/${asset}/sbom`).then(setDoc).catch((e) => { if (e.status !== 404) setErr(e.message); }); }, [asset, orgId]);
  const gen = async () => { setBusy(true); setErr(null); try { await api(`/orgs/${orgId}/assets/${asset}/sbom`, { method: "POST", body: JSON.stringify({ path }) }); setDoc(await api(`/orgs/${orgId}/assets/${asset}/sbom`)); } catch (e: any) { setErr(e.message); } finally { setBusy(false); } };
  const vulnRefs = new Set<string>((doc?.vulnerabilities ?? []).flatMap((v: any) => v.affects.map((a: any) => a.ref)));
  const comps = (doc?.components ?? []).filter((c: any) => !q || c.name.toLowerCase().includes(q.toLowerCase()));
  const direct = (c: any) => c.properties?.find((p: any) => p.name === "sentinelx:direct")?.value;
  const save = () => { const url = URL.createObjectURL(new Blob([JSON.stringify(doc, null, 2)], { type: "application/json" })); const a = document.createElement("a"); a.href = url; a.download = "sbom.cdx.json"; a.click(); URL.revokeObjectURL(url); };
  return (
    <Page title="SBOM explorer" subtitle="CycloneDX 1.5 inventory built from real manifests (requirements.txt, package-lock.json). Unpinned requirements are skipped and counted, never guessed.">
      <Err message={err} />
      <div className="mb-6 flex flex-wrap items-end gap-3">
        <label><span className="mb-1 block text-muted">Asset</span><select value={asset} onChange={(e) => setAsset(e.target.value)}><option value="">Choose...</option>{(assets ?? []).filter((a) => ["application", "repository"].includes(a.kind)).map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</select></label>
        <label className="min-w-64 flex-1"><span className="mb-1 block text-muted">Workspace path</span><input className="w-full" value={path} onChange={(e) => setPath(e.target.value)} placeholder="Directory inside the authorized workspace root" /></label>
        <button className={btnPrimary} disabled={!asset || !path || busy} onClick={gen}>{busy ? "Generating..." : "Generate SBOM"}</button>
        {doc && <button className={btn} onClick={save}>Download JSON</button>}
      </div>
      {!doc ? <Empty>{asset ? "No SBOM for this asset yet. Generate one from its workspace." : "Choose an asset."}</Empty> : (
        <>
          <p className="mb-3 text-muted">{doc.components.length} components · {vulnRefs.size} with scanner-reported vulnerabilities · generated {new Date(doc.metadata.timestamp).toLocaleString()}</p>
          <input className="mb-3 w-full max-w-sm" placeholder="Filter components" aria-label="Filter components" value={q} onChange={(e) => setQ(e.target.value)} />
          <div className="overflow-x-auto rounded border border-line"><table className="w-full text-left"><thead className="bg-panel text-muted"><tr>{["Component", "Version", "Dependency", "Vulnerable", "Package URL"].map((h) => <th key={h} className="px-3 py-2 font-normal">{h}</th>)}</tr></thead>
            <tbody className="divide-y divide-line">{comps.map((c: any) => (
              <tr key={c["bom-ref"]}><td className="px-3 py-2">{c.name}</td><td className="px-3 py-2">{c.version}</td><td className="px-3 py-2 text-muted">{direct(c) === "true" ? "Direct" : direct(c) === "false" ? "Transitive" : "Pinned"}</td>
                <td className="px-3 py-2">{vulnRefs.has(c["bom-ref"]) ? <span className="text-crit">Yes</span> : <span className="text-muted">None reported</span>}</td><td className="break-all px-3 py-2 text-muted">{c.purl}</td></tr>))}</tbody></table></div>
        </>)}
    </Page>
  );
}
