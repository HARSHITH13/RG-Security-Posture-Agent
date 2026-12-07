// REST shapes are generated from the backend contract (backend/openapi.json -> schema.gen.ts via `npm run gen:api`).
// Graph and chat shapes stay hand-written until their endpoints exist (Phase 3 / task 2.6).
import type { components } from './schema.gen';

type Schemas = components['schemas'];

export type Me = Schemas['Me'];
export type HeatmapCell = Schemas['HeatmapCell'];
export type HeatmapArea = Schemas['HeatmapArea'];
export type OverviewSummary = Schemas['OverviewSummary'];
export type ScanInfo = Schemas['ScanInfo'];
export type IngestHealth = Schemas['IngestHealth'];
export type Overview = Schemas['Overview'];
export type Finding = Schemas['Finding'];
export type Advisory = Schemas['Advisory'];
export type MatchAdvisoryRef = Schemas['MatchAdvisoryRef'];
export type Match = Schemas['Match'];
export type ScanRequest = Schemas['ScanRequest'];
export type ScanAccepted = Schemas['ScanAccepted'];
export type ScanStatus = Schemas['ScanStatus'];
export type IngestAccepted = Schemas['IngestAccepted'];
export type IngestRun = Schemas['IngestRun'];

export type AreaKey = HeatmapArea['key'];
export type CellStatus = HeatmapCell['status'];
export type Readiness = Overview['readiness'];
export type Severity = Finding['severity'];
export type Confidence = Finding['confidence'];
export type Verdict = Match['verdict'];
export type FindingStatus = Finding['status'];
export type SourceKind = ScanRequest['kind'];

export type GraphNodeType =
  | 'advisory'
  | 'component'
  | 'module'
  | 'resource'
  | 'repo'
  | 'rg'
  | 'finding'
  | 'tenant'
  | 'subscription'
  | 'st011'
  | 'owasp'
  | 'cve'
  | 'team';

export interface GraphNode {
  id: string;
  type: GraphNodeType;
  label: string;
  rg?: string;
  zero_day?: boolean;
  props: Record<string, unknown>;
}

export interface GraphEdge {
  from: string;
  to: string;
  rel: string;
  confidence: Confidence | null;
  evidence: Record<string, unknown> | null;
  first_seen: string | null;
  last_seen: string | null;
}

/** GET /api/graph */
export interface Graph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  paths: string[][];
}

export interface ChatTurn {
  role: 'user' | 'assistant';
  content: string;
}

/** POST /api/chat */
export interface ChatRequest {
  message: string;
  history: ChatTurn[];
  context: { area?: string; module?: string };
}

export interface ChatCitation {
  type: string;
  id: string;
  label: string;
  url?: string;
}

export interface ChatResponse {
  answer_markdown: string;
  sections: {
    confirmed: unknown[];
    advisory_matches: unknown[];
    plan: unknown[];
  };
  citations: ChatCitation[];
  actions: { kind: 'draft_ticket'; payload: unknown }[];
}
