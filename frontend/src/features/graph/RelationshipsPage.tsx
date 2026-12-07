import { useMemo, useState, type KeyboardEvent } from 'react';
import { IxCard, IxCardContent, IxPill, IxEmptyState, IxTypography } from '@siemens/ix-react';
import { iconHierarchy } from '@siemens/ix-icons/icons';
import { useGraph } from '../../api/hooks';
import type { Graph, GraphNode } from '../../api/types';
import { PageHeader } from '../../components/PageHeader';
import { QueryState } from '../../components/QueryState';

// Columns: advisory | component | module/resource | repo/RG/finding.
const GCOL: Partial<Record<GraphNode['type'], number>> = {
  advisory: 0,
  cve: 0,
  component: 1,
  module: 2,
  resource: 2,
  repo: 3,
  rg: 3,
  finding: 3,
};
const GHEAD = ['Advisory', 'Component', 'Module / Azure resource', 'Repo / RG / finding'];
const W = 190;
const H = 36;
const X0 = 10;
const STEP = 250;

function walk(g: Graph, start: string, dir: 'down' | 'up'): Set<string> {
  const seen = new Set<string>();
  const queue = [start];
  while (queue.length) {
    const x = queue.pop()!;
    for (const e of g.edges) {
      const next = dir === 'down' ? (e.from === x ? e.to : null) : e.to === x ? e.from : null;
      if (next !== null && !seen.has(next)) {
        seen.add(next);
        queue.push(next);
      }
    }
  }
  return seen;
}

const truncate = (s: string, n = 29) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

export function RelationshipsPage() {
  const { data, isLoading, error } = useGraph();
  const [picked, setPicked] = useState<string | null>(null);
  const graph: Graph = data ?? { nodes: [], edges: [], paths: [] };

  const selId = useMemo(() => {
    if (picked && graph.nodes.some((n) => n.id === picked)) return picked;
    return (graph.nodes.find((n) => n.type === 'advisory' && n.zero_day) ?? graph.nodes[0])?.id ?? null;
  }, [picked, graph.nodes]);

  const layout = useMemo(() => {
    const cols: GraphNode[][] = [[], [], [], []];
    for (const n of graph.nodes) cols[GCOL[n.type] ?? 3]!.push(n);
    const pos: Record<string, { x: number; y: number }> = {};
    cols.forEach((c, i) => {
      const row = Math.min(52, 310 / Math.max(1, c.length));
      c.forEach((n, k) => {
        pos[n.id] = { x: X0 + i * STEP, y: 44 + k * row };
      });
    });
    return pos;
  }, [graph.nodes]);

  const header = (
    <PageHeader
      title="Relationships"
      subtitle="Select a node. Downstream shows what it reaches (blast radius), upstream shows what leads to it."
    />
  );

  if (!selId) {
    return (
      <>
        {header}
        <div className="page">
          <QueryState isLoading={isLoading} error={error} label="graph" />
          {!isLoading && !error && (
            <IxEmptyState icon={iconHierarchy} header="No graph data yet" description="Run a scan to build the graph." />
          )}
        </div>
      </>
    );
  }

  const down = walk(graph, selId, 'down');
  const up = walk(graph, selId, 'up');
  const fw = new Set([selId, ...down]);
  const bk = new Set([selId, ...up]);
  const hit = new Set([...fw, ...bk]);
  const byId = new Map(graph.nodes.map((n) => [n.id, n]));
  const sel = byId.get(selId)!;

  const onKey = (ev: KeyboardEvent<SVGGElement>, id: string) => {
    if (ev.key === 'Enter' || ev.key === ' ') {
      ev.preventDefault();
      setPicked(id);
    }
  };

  const group = (set: Set<string>) => {
    const m = new Map<string, string[]>();
    for (const id of set) {
      const n = byId.get(id);
      if (n) m.set(n.type, [...(m.get(n.type) ?? []), n.label]);
    }
    if (m.size === 0) return <IxTypography textColor="secondary">Nothing connected in this direction.</IxTypography>;
    return (
      <ul className="item-list">
        {[...m.entries()].map(([t, labels]) => (
          <li className="item" key={t}>
            <IxPill variant="neutral" outline>
              {t} · {labels.length}
            </IxPill>
            <span className="item-text">{labels.join(', ')}</span>
          </li>
        ))}
      </ul>
    );
  };

  return (
    <>
      {header}
      <div className="page graph-layout">
        <IxCard className="graph-card">
          <IxCardContent>
            <div className="section-head">
              <div>
                <h2 className="section-title">Blast radius</h2>
                <IxTypography format="body-sm" textColor="secondary">
                  Click or press Enter on a node to trace its paths.
                </IxTypography>
              </div>
              <ul className="legend" aria-label="Legend">
                <li>
                  <i className="lg-node t-advisory" aria-hidden="true" />
                  Advisory
                </li>
                <li>
                  <i className="lg-node t-component" aria-hidden="true" />
                  Component
                </li>
                <li>
                  <i className="lg-node t-module" aria-hidden="true" />
                  Module / resource
                </li>
                <li>
                  <i className="lg-node t-repo" aria-hidden="true" />
                  Repo / RG / finding
                </li>
                <li>
                  <i className="lg-node zd" aria-hidden="true" />
                  Zero-day
                </li>
                <li>
                  <i className="lg-edge" aria-hidden="true" />
                  Relationship
                </li>
                <li>
                  <i className="lg-edge hit" aria-hidden="true" />
                  Selected path
                </li>
              </ul>
            </div>
            <div className="scroll-x graph-canvas">
              <svg
                className="gsvg"
                viewBox={`0 0 960 ${Math.max(120, ...Object.values(layout).map((p) => p.y + H + 12))}`}
                role="group"
                aria-label="Relationship graph"
              >
                {GHEAD.map((h, i) => (
                  <text className="gcol" key={h} x={X0 + i * STEP} y={22}>
                    {h}
                  </text>
                ))}
                {graph.edges.map((e, i) => {
                  const a = layout[e.from];
                  const b = layout[e.to];
                  if (!a || !b) return null;
                  const x1 = a.x + W;
                  const y1 = a.y + H / 2;
                  const x2 = b.x;
                  const y2 = b.y + H / 2;
                  const on = (fw.has(e.from) && fw.has(e.to)) || (bk.has(e.from) && bk.has(e.to));
                  const tip = [e.rel, e.confidence && `confidence ${e.confidence}`, e.last_seen && `last seen ${e.last_seen}`]
                    .filter(Boolean)
                    .join(' · ');
                  return (
                    <path
                      key={`${e.from}-${e.to}-${e.rel}-${i}`}
                      className={`gedge ${on ? 'hit' : hit.size > 1 ? 'dim' : ''}`}
                      d={`M${x1} ${y1}C${x1 + 40} ${y1} ${x2 - 40} ${y2} ${x2} ${y2}`}
                    >
                      <title>{tip}</title>
                    </path>
                  );
                })}
                {graph.nodes.map((n) => {
                  const p = layout[n.id];
                  if (!p) return null;
                  const cls = [
                    'gnode',
                    `t-${n.type}`,
                    n.zero_day ? 'zd' : '',
                    n.id === selId ? 'sel' : '',
                    hit.has(n.id) ? 'hit' : hit.size > 1 ? 'dim' : '',
                  ]
                    .filter(Boolean)
                    .join(' ');
                  return (
                    <g
                      key={n.id}
                      className={cls}
                      tabIndex={0}
                      role="button"
                      aria-pressed={n.id === selId}
                      aria-label={`${n.type}: ${n.label}`}
                      transform={`translate(${p.x} ${p.y})`}
                      onClick={() => setPicked(n.id)}
                      onKeyDown={(ev) => onKey(ev, n.id)}
                    >
                      <rect width={W} height={H} rx={4} />
                      <text x={10} y={22}>
                        {truncate(n.label)}
                      </text>
                      <title>{n.label}</title>
                    </g>
                  );
                })}
              </svg>
            </div>
          </IxCardContent>
        </IxCard>
        <IxCard className="graph-detail" aria-live="polite">
          <IxCardContent>
            <div className="section-head">
              <h2 className="section-title">{sel.label}</h2>
              <IxPill variant="neutral" outline>
                {sel.type}
              </IxPill>
            </div>
            <div className="two-col">
              <div>
                <h3 className="section-label">Downstream: what it reaches</h3>
                {group(down)}
              </div>
              <div>
                <h3 className="section-label">Upstream: what leads here</h3>
                {group(up)}
              </div>
            </div>
          </IxCardContent>
        </IxCard>
      </div>
    </>
  );
}
