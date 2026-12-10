import type { Graph, GraphEdge, GraphNode } from '../../api/types';

// Blast-radius traversal, mirroring the backend `traversal_rule` for purpose 'blast_radius' (docs/03 "Blast radius").
// Edges are stored in the graph model's direction (e.g. module -depends_on-> component); 'rev' relations point
// against the direction in which a vulnerability spreads, so they are flipped for tracing and drawing.
// Other relations (module -has-> finding, owns, identifies, ...) are context only: a finding in an affected module
// is not caused by the advisory, so it is not part of its blast radius.
const IMPACT: Record<string, 'fwd' | 'rev'> = {
  affects: 'fwd',
  depends_on: 'rev',
  runs_or_uses: 'rev',
  contains: 'rev',
  linked_to: 'fwd',
};

/** Whether an edge is followed when tracing blast radius. */
export const isImpact = (e: GraphEdge): boolean => e.rel in IMPACT;

/** [from, to] in impact direction: advisory -> component -> module/resource -> repo/RG. */
export function flow(e: GraphEdge): [string, string] {
  return IMPACT[e.rel] === 'rev' ? [e.to, e.from] : [e.from, e.to];
}

/** Nodes reachable from `start` downstream (what it reaches) or upstream (what leads to it) over impact edges. */
export function trace(g: Graph, start: string, dir: 'down' | 'up'): Set<string> {
  const next = new Map<string, string[]>();
  for (const e of g.edges) {
    if (!isImpact(e)) continue;
    const [a, b] = flow(e);
    const [k, v] = dir === 'down' ? [a, b] : [b, a];
    next.set(k, [...(next.get(k) ?? []), v]);
  }
  const seen = new Set<string>();
  const queue = [start];
  while (queue.length) {
    for (const n of next.get(queue.pop()!) ?? []) {
      if (n !== start && !seen.has(n)) {
        seen.add(n);
        queue.push(n);
      }
    }
  }
  return seen;
}

export interface Slot {
  col: number;
  /** Row in whole-row units; nodes are aligned with their neighbours, so this may be fractional. */
  row: number;
}

/**
 * Assigns every node a column and a distinct row. Rows inside a column are ordered by the mean row of their
 * neighbours in the adjacent column (barycentre heuristic, a few up/down sweeps) to cut down edge crossings.
 */
export function layoutGraph(
  g: Graph,
  colOf: (n: GraphNode) => number,
  ncols: number,
): { slots: Record<string, Slot>; rows: number } {
  const cols: string[][] = Array.from({ length: ncols }, () => []);
  const colById = new Map<string, number>();
  const sorted = [...g.nodes].sort((a, b) => a.label.localeCompare(b.label) || a.id.localeCompare(b.id));
  for (const n of sorted) {
    const c = Math.min(ncols - 1, Math.max(0, colOf(n)));
    cols[c]!.push(n.id);
    colById.set(n.id, c);
  }

  const nbrs = new Map<string, string[]>();
  for (const e of g.edges) {
    if (!colById.has(e.from) || !colById.has(e.to)) continue;
    nbrs.set(e.from, [...(nbrs.get(e.from) ?? []), e.to]);
    nbrs.set(e.to, [...(nbrs.get(e.to) ?? []), e.from]);
  }

  const rank = (ids: string[]) => new Map(ids.map((id, i) => [id, i]));
  const reorder = (c: number, ref: number) => {
    const idx = rank(cols[ref]!);
    const key = new Map<string, number>();
    cols[c]!.forEach((id, i) => {
      const hits = (nbrs.get(id) ?? []).map((n) => idx.get(n)).filter((v): v is number => v !== undefined);
      // Unconnected nodes keep their current position relative to the rest.
      key.set(id, hits.length ? hits.reduce((s, v) => s + v, 0) / hits.length : i);
    });
    cols[c]!.sort((a, b) => key.get(a)! - key.get(b)!);
  };
  for (let pass = 0; pass < 3; pass++) {
    for (let c = 1; c < ncols; c++) reorder(c, c - 1);
    for (let c = ncols - 2; c >= 0; c--) reorder(c, c + 1);
  }

  // The tallest column is stacked from the top; every other column is placed outwards from it, each node level
  // with the mean row of its neighbours and pushed down just enough not to overlap the node above.
  const rowOf = new Map<string, number>();
  const anchor = cols.reduce((best, ids, c) => (ids.length > cols[best]!.length ? c : best), 0);
  cols[anchor]!.forEach((id, i) => rowOf.set(id, i));
  const place = (c: number, ref: number) => {
    let prev = -1;
    for (const id of cols[c]!) {
      const hits = (nbrs.get(id) ?? []).filter((n) => colById.get(n) === ref && rowOf.has(n)).map((n) => rowOf.get(n)!);
      const want = hits.length ? hits.reduce((s, v) => s + v, 0) / hits.length : prev + 1;
      prev = Math.max(want, prev + 1);
      rowOf.set(id, prev);
    }
  };
  for (let c = anchor - 1; c >= 0; c--) place(c, c + 1);
  for (let c = anchor + 1; c < ncols; c++) place(c, c - 1);

  const slots: Record<string, Slot> = {};
  let rows = 0;
  cols.forEach((ids, c) => {
    for (const id of ids) {
      const row = rowOf.get(id)!;
      slots[id] = { col: c, row };
      rows = Math.max(rows, row + 1);
    }
  });
  return { slots, rows };
}

/** The advisory uuid of a graph node id (`advisory:<uuid>`), else null. */
export function advisoryId(nodeId: string | null | undefined): string | null {
  return nodeId?.startsWith('advisory:') ? nodeId.slice('advisory:'.length) : null;
}
