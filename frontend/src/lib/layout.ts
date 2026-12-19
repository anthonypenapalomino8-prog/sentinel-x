export interface GraphNode { id: number }
export interface GraphEdge { source: number; target: number }

/** Layered layout: rank = longest path from a node with no incoming edge, so risk visibly flows left to right. Cycle-safe. */
export function layout(nodes: GraphNode[], edges: GraphEdge[], dx = 300, dy = 120) {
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
  return nodes.map((n) => {
    const r = rank[n.id] ?? 0;
    rows[r] = (rows[r] ?? -1) + 1;
    return { id: n.id, x: r * dx, y: rows[r] * dy };
  });
}
