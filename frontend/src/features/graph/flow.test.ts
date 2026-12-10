import { describe, expect, it } from 'vitest';
import type { Graph, GraphEdge, GraphNode } from '../../api/types';
import { advisoryId, layoutGraph, trace } from './flow';

const e = (from: string, to: string, rel: string): GraphEdge => ({
  from,
  to,
  rel,
  confidence: 'high',
  evidence: null,
  first_seen: null,
  last_seen: null,
});

// Stored directions as written by the graph updater.
const g: Graph = {
  nodes: [],
  paths: [],
  truncated: 0,
  edges: [
    e('advisory:1', 'component:lib@1', 'affects'),
    e('module:m', 'component:lib@1', 'depends_on'),
    e('repo:r', 'module:m', 'contains'),
    e('repo:r', 'rg:a', 'linked_to'),
    e('resource:db', 'component:lib@1', 'runs_or_uses'),
    e('rg:a', 'resource:db', 'contains'),
    e('module:m', 'finding:f', 'has'),
  ],
};

describe('trace', () => {
  it('follows impact direction through relations stored against it', () => {
    expect([...trace(g, 'advisory:1', 'down')].sort()).toEqual(
      ['component:lib@1', 'module:m', 'repo:r', 'resource:db', 'rg:a'].sort(),
    );
    expect([...trace(g, 'module:m', 'up')].sort()).toEqual(['advisory:1', 'component:lib@1']);
  });

  it('does not count findings of an affected module as blast radius', () => {
    expect(trace(g, 'advisory:1', 'down').has('finding:f')).toBe(false);
    expect(trace(g, 'finding:f', 'up').size).toBe(0);
  });
});

describe('layoutGraph', () => {
  const node = (id: string, label: string) => ({ id, label, type: id.split(':')[0] }) as GraphNode;
  const col = (n: GraphNode) => (n.type === 'advisory' ? 0 : 1);

  it('gives every node in a column its own row and aligns nodes with their neighbours', () => {
    const nodes = [node('advisory:a', 'a'), ...Array.from({ length: 40 }, (_, i) => node(`component:c${i}`, `c${i}`))];
    const edges = nodes.slice(11, 21).map((n) => e('advisory:a', n.id, 'affects'));
    const { slots, rows } = layoutGraph({ nodes, edges, paths: [], truncated: 0 }, col, 2);
    expect(rows).toBe(40);
    const comp = nodes.slice(1).map((n) => slots[n.id]!.row);
    expect(new Set(comp).size).toBe(40);
    expect(Math.min(...comp)).toBe(0);
    const linked = edges.map((x) => slots[x.to]!.row);
    expect(slots['advisory:a']!.row).toBe(linked.reduce((s, v) => s + v, 0) / linked.length);
  });

  it('orders nodes next to their neighbours to avoid crossings', () => {
    const nodes = [node('advisory:a', 'a'), node('advisory:b', 'b'), node('component:x', 'x'), node('component:y', 'y')];
    const edges = [e('advisory:a', 'component:y', 'affects'), e('advisory:b', 'component:x', 'affects')];
    const { slots } = layoutGraph({ nodes, edges, paths: [], truncated: 0 }, col, 2);
    expect(slots['advisory:a']!.row < slots['advisory:b']!.row).toBe(slots['component:y']!.row < slots['component:x']!.row);
  });
});

describe('advisoryId', () => {
  it('extracts the uuid only from advisory nodes', () => {
    expect(advisoryId('advisory:abc')).toBe('abc');
    expect(advisoryId('component:pkg:npm/advisory:x')).toBeNull();
    expect(advisoryId(null)).toBeNull();
  });
});
