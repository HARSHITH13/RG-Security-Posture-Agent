// Response shapes from docs/03-detailed-design.md section 3 (API contract).

export type AreaKey = 'APP' | 'DEP' | 'CFG' | 'THREAT';
export type CellStatus = 'ok' | 'risk' | 'gap' | 'na';
export type Readiness = 'At risk' | 'Watch' | 'Healthy';
export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type Confidence = 'high' | 'medium' | 'low';
export type Verdict = 'affected' | 'not_affected' | 'unknown';

/** GET /api/me */
export interface Me {
  name: string;
  upn: string;
  tenant_id: string;
  roles: string[];
}

export interface HeatmapCell {
  module: string;
  status: CellStatus;
  score: number;
  count: number;
}

export interface HeatmapArea {
  key: AreaKey;
  name: string;
  desc: string;
  cells: HeatmapCell[];
}

export interface OverviewSummary {
  open_findings: number;
  advisories_today: number;
  zero_day_matches: number;
  components: number;
}

export interface ScanInfo {
  target: string;
  scanned_at: string;
}

export interface IngestHealth {
  status: 'ok' | 'stale' | 'failed';
  last_success_at: string | null;
  last_error: string | null;
}

/** GET /api/overview */
export interface Overview {
  score: number;
  readiness: Readiness;
  modules: string[];
  areas: HeatmapArea[];
  summary: OverviewSummary;
  scan: ScanInfo | null;
  ingest_health: IngestHealth;
}

export type FindingStatus = 'open' | 'fixed' | 'suppressed';

/** GET /api/findings item */
export interface Finding {
  /** Lifecycle status (the API filters on `?status`); treated as `open` when absent. */
  status?: FindingStatus;
  rule_id: string;
  area: AreaKey;
  module: string;
  severity: Severity;
  confidence: Confidence;
  title: string;
  file: string;
  line: number | null;
  snippet: string | null;
  owasp: string | null;
  st011: string | null;
  first_seen: string;
}

/** GET /api/advisories item */
export interface Advisory {
  id: string;
  title: string;
  url: string;
  source_attribution: string;
  cves: string[];
  owasp: string | null;
  is_zero_day: boolean;
  actively_exploited: boolean;
  severity: Severity | null;
  first_seen: string;
  summary: string;
}

export interface MatchAdvisoryRef {
  id: string;
  title: string;
  url: string;
}

/** GET /api/matches item */
export interface Match {
  component: string;
  version: string | null;
  module: string;
  resource: string | null;
  advisory: MatchAdvisoryRef;
  cves: string[];
  is_zero_day: boolean;
  confidence: Confidence;
  verdict: Verdict;
  reason: string;
  kind: 'advisory_match';
}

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

export type SourceKind = 'local' | 'github' | 'azure';

/** POST /api/scan */
export interface ScanRequest {
  kind: SourceKind;
  ref: string;
  branch?: string;
}
export interface ScanAccepted {
  scan_id: string;
}

/** POST /api/ingest */
export interface IngestAccepted {
  run_id: string;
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
