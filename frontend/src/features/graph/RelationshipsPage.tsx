import { useEffect, useMemo, useState, type KeyboardEvent } from 'react';
import { IxCard, IxCardContent, IxPill, IxEmptyState, IxTypography } from '@siemens/ix-react';
import { iconHierarchy } from '@siemens/ix-icons/icons';
import { useBlastRadius, useGraph } from '../../api/hooks';
import type { Graph, GraphNode } from '../../api/types';
import { PageHeader } from '../../components/PageHeader';
import { QueryState } from '../../components/QueryState';
import { advisoryId, flow, isImpact, layoutGraph, trace } from './flow';

// Columns: advisory | component | module/resource | repo/RG/finding/owner.
const GCOL: Partial<Record<GraphNode['type'], number>> = {
  advisory: 0,
  cve: 0,
  component: 1,
  module: 2,
  resource: 2,
  repo: 3,
  rg: 3,
  finding: 3,
  team: 3,
};
const GHEAD = ['Advisory', 'Component', 'Module / Azure resource', 'Repo / RG / finding / owner'];
const H = 32;
const PITCH = H + 10;
const PAD = 16;
const X0 = 16;
// Right-hand room for same-column edges, which loop out past the node.
const LOOP = 40;
const MIN_WIDTH = 960;
// Approximate advance of an 11px bold glyph, used to truncate labels to the node width.
const CHAR_PX = 6.6;

const truncate = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/** Tracks the size of a scroll container so the graph uses the available width without scaling text. */
function useSize() {
  const [el, setEl] = useState<HTMLDivElement | null>(null);
  const [size, setSize] = useState({ width: MIN_WIDTH, height: 0 });
  useEffect(() => {
    if (!el || typeof ResizeObserver === 'undefined') return;
    const measure = () => setSize({ width: el.clientWidth, height: el.clientHeight });
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    measure();
    return () => ro.disconnect();
  }, [el]);
  return [setEl, size, el] as const;
}

export function RelationshipsPage() {
  const { data, isLoading, error } = useGraph();
  const [picked, setPicked] = useState<string | null>(null);
  const graph: Graph = data ?? { nodes: [], edges: [], paths: [], truncated: 0 };

  const selId = useMemo(() => {
    if (picked && graph.nodes.some((n) => n.id === picked)) return picked;
    return (graph.nodes.find((n) => n.type === 'advisory' && n.zero_day) ?? graph.nodes[0])?.id ?? null;
  }, [picked, graph.nodes]);

  const [canvasRef, canvasSize, canvasEl] = useSize();
  const svgWidth = Math.max(MIN_WIDTH, canvasSize.width);
  const W = Math.min(300, Math.max(190, Math.round((svgWidth - X0 - LOOP) / GHEAD.length - 64)));
  const STEP = (svgWidth - X0 - LOOP - W) / (GHEAD.length - 1);
  const maxChars = Math.floor((W - 20) / CHAR_PX);

  const { slots, rows } = useMemo(
    () => layoutGraph(graph, (n) => GCOL[n.type] ?? 3, GHEAD.length),
    [graph],
  );
  const layout = useMemo(() => {
    const pos: Record<string, { x: number; y: number }> = {};
    for (const [id, s] of Object.entries(slots)) pos[id] = { x: X0 + s.col * STEP, y: PAD + s.row * PITCH };
    return pos;
  }, [slots, STEP]);
  const svgHeight = Math.max(120, 2 * PAD + rows * PITCH - (PITCH - H));

  // Bring the selected node into view (e.g. the default zero-day advisory far down a long column). The canvas sits
  // inside web components that lay out late, so this also re-runs once the canvas first gets a height.
  const selY = selId ? layout[selId]?.y : undefined;
  const laidOut = canvasSize.height > 0;
  useEffect(() => {
    if (!canvasEl || !laidOut || selY === undefined) return;
    const head = canvasEl.querySelector<HTMLElement>('.graph-heads')?.offsetHeight ?? 0;
    const top = canvasEl.scrollTop;
    const visible = canvasEl.clientHeight - head;
    if (selY < top || selY + H > top + visible) {
      canvasEl.scrollTo({ top: Math.max(0, selY - (visible - H) / 2) });
    }
    // Only when the selection changes, not on every resize.
  }, [canvasEl, laidOut, selId]);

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

  const down = trace(graph, selId, 'down');
  const up = trace(graph, selId, 'up');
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
                  Click or press Enter on a node to trace its paths. Findings are shown for context and are not part
                  of an advisory's blast radius.
                  {graph.truncated > 0 && ` ${graph.truncated} more nodes not shown.`}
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
            <div className="graph-canvas" ref={canvasRef}>
              <div className="graph-heads" style={{ width: svgWidth }} aria-hidden="true">
                {GHEAD.map((h, i) => (
                  <span className="gcol" key={h} style={{ left: X0 + i * STEP, width: W }}>
                    {h}
                  </span>
                ))}
              </div>
              <svg
                className="gsvg"
                width={svgWidth}
                height={svgHeight}
                viewBox={`0 0 ${svgWidth} ${svgHeight}`}
                role="group"
                aria-label="Relationship graph"
              >
                {graph.edges.map((e, i) => {
                  const [src, dst] = flow(e);
                  const [a, b] = [layout[src], layout[dst]].sort((p, q) => (p?.x ?? 0) - (q?.x ?? 0));
                  if (!a || !b) return null;
                  const y1 = a.y + H / 2;
                  const y2 = b.y + H / 2;
                  const on = isImpact(e) && ((fw.has(src) && fw.has(dst)) || (bk.has(src) && bk.has(dst)));
                  const tip = [e.rel, e.confidence && `confidence ${e.confidence}`, e.last_seen && `last seen ${e.last_seen}`]
                    .filter(Boolean)
                    .join(' · ');
                  let d: string;
                  if (a.x === b.x) {
                    // Same column (e.g. repo -> finding): loop out to the right instead of cutting across nodes.
                    const x = a.x + W;
                    const out = Math.min(LOOP - 4, 10 + Math.abs(y2 - y1) / 12);
                    d = `M${x} ${y1}C${x + out} ${y1} ${x + out} ${y2} ${x} ${y2}`;
                  } else {
                    const x1 = a.x + W;
                    const x2 = b.x;
                    const bend = Math.max(40, (x2 - x1) / 2);
                    d = `M${x1} ${y1}C${x1 + bend} ${y1} ${x2 - bend} ${y2} ${x2} ${y2}`;
                  }
                  return (
                    <path
                      key={`${e.from}-${e.to}-${e.rel}-${i}`}
                      className={`gedge ${on ? 'hit' : hit.size > 1 ? 'dim' : ''}`}
                      d={d}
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
                      <text x={10} y={H / 2 + 4}>
                        {truncate(n.label, maxChars)}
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
            {advisoryId(selId) && <Owners advisoryId={advisoryId(selId)!} />}
          </IxCardContent>
        </IxCard>
      </div>
    </>
  );
}

function Owners({ advisoryId }: { advisoryId: string }) {
  const { data, isLoading, error } = useBlastRadius(advisoryId);
  return (
    <div>
      <h3 className="section-label">Who to notify</h3>
      <QueryState isLoading={isLoading} error={error} label="owners" />
      {data && data.teams.length === 0 && (
        <IxTypography textColor="secondary">No owner recorded for the affected repos, RGs or resources.</IxTypography>
      )}
      {data && data.teams.length > 0 && (
        <ul className="item-list">
          {data.teams.map((t) => (
            <li className="item" key={t.id}>
              <IxPill variant="neutral" outline>
                {t.sources.join(', ')}
              </IxPill>
              <span className="item-text">
                {t.label}
                {t.contact ? ` (${t.contact})` : ''}: owns {t.owns.length}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
