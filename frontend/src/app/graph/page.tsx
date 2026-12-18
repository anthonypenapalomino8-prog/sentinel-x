"use client";
import "reactflow/dist/style.css";
import { useMemo, useState } from "react";
import ReactFlow, { Background, Controls, MarkerType, type Edge, type Node } from "reactflow";
import { Empty, Err, Page } from "@/components/ui";
import { useOrgData } from "@/lib/hooks";

const COLOR: Record<string, string> = { critical: "#F0506E", high: "#F5A524", medium: "#8E7CF8", low: "#37D0E6" };

function layout(nodes: any[], edges: any[]) {
  // Layered layout: rank = longest path from a node with no incoming edge, so risk visibly flows left to right.
  const rank: Record<number, number> = {};
  const incoming: Record<number, number[]> = {};
  nodes.forEach((n) => (incoming[n.id] = []));
  edges.forEach((e) => incoming[e.target]?.push(e.source));
  const visit = (id: number, seen: Set<number>): number => {
    if (rank[id] !== undefined) return rank[id];
    if (seen.has(id)) return 0;
    seen.add(id);
    rank[id] = incoming[id].length ? 1 + Math.max(...incoming[id].map((s) => visit(s, seen))) : 0;
    return rank[id];
  };
  nodes.forEach((n) => visit(n.id, new Set()));
  const rows: Record<number, number> = {};
  return nodes.map((n) => { const r = rank[n.id] ?? 0; rows[r] = (rows[r] ?? -1) + 1; return { id: n.id, x: r * 300, y: rows[r] * 120 }; });
}

export default function Graph() {
  const { data, error, loading } = useOrgData<any>("/graph");
  const [sel, setSel] = useState<any>(null);
  const { nodes, edges } = useMemo(() => {
    if (!data) return { nodes: [] as Node[], edges: [] as Edge[] };
    const pos = Object.fromEntries(layout(data.nodes, data.edges).map((p) => [p.id, p]));
    const nodes: Node[] = data.nodes.map((n: any) => ({
      id: String(n.id), position: { x: pos[n.id].x, y: pos[n.id].y }, data: { label: (
        <div className="text-left">
          <div className="font-medium">{n.name}</div>
          <div className="text-xs text-muted">{n.kind}{n.internet_exposed ? " · internet-exposed" : ""}</div>
          <div className="mt-1 text-xs">{n.open_findings} open{n.top_score != null ? ` · top score ${n.top_score}` : ""}</div>
          {n.effective_criticality !== n.criticality && <div className="text-xs" style={{ color: COLOR[n.effective_criticality] }}>inherits {n.effective_criticality}</div>}
        </div>) },
      style: { background: "#0E1526", color: "#E7ECF6", border: `1px solid ${COLOR[n.effective_criticality] ?? "#1F2A42"}`, borderRadius: 6, padding: 8, width: 220 },
    }));
    const edges: Edge[] = data.edges.map((e: any, i: number) => ({ id: `e${i}`, source: String(e.source), target: String(e.target), label: e.relation, animated: false,
      style: { stroke: "#5B6781" }, labelStyle: { fill: "#8A96AE", fontSize: 11 }, labelBgStyle: { fill: "#080D18" }, markerEnd: { type: MarkerType.ArrowClosed, color: "#5B6781" } }));
    return { nodes, edges };
  }, [data]);
  return (
    <Page title="Risk graph" subtitle="Assets and how they depend on each other. An asset's border color is its effective criticality: the highest level among the assets it supports.">
      <Err message={error} />
      {loading ? <p className="text-muted">Loading graph...</p> : !data?.nodes.length ? <Empty>No assets yet. Register assets and link them under Assets and scans.</Empty> : (
        <div className="grid gap-4 lg:grid-cols-[1fr_16rem]">
          <div className="h-[520px] rounded border border-line" aria-label="Asset dependency graph">
            <ReactFlow nodes={nodes} edges={edges} fitView proOptions={{ hideAttribution: true }} nodesConnectable={false} onNodeClick={(_, n) => setSel(data.nodes.find((x: any) => String(x.id) === n.id))}>
              <Background color="#1F2A42" gap={24} /><Controls showInteractive={false} />
            </ReactFlow>
          </div>
          <aside className="rounded border border-line bg-panel p-4" aria-live="polite">
            {sel ? (<dl className="space-y-2"><div><dt className="text-muted">Asset</dt><dd className="font-medium">{sel.name}</dd></div>
              <div><dt className="text-muted">Own criticality</dt><dd className="capitalize">{sel.criticality}</dd></div>
              <div><dt className="text-muted">Effective criticality</dt><dd className="capitalize" style={{ color: COLOR[sel.effective_criticality] }}>{sel.effective_criticality}</dd></div>
              <div><dt className="text-muted">Open findings</dt><dd>{sel.open_findings}{sel.top_category ? ` (highest: ${sel.top_category})` : ""}</dd></div>
              <div><dt className="text-muted">Exposure</dt><dd>{sel.internet_exposed ? "Internet-facing" : "Internal"}</dd></div></dl>)
              : <p className="text-muted">Select an asset to see how its risk is derived.</p>}
          </aside>
        </div>)}
    </Page>
  );
}
