// REST shapes are generated from the backend contract (backend/openapi.json -> schema.gen.ts via `npm run gen:api`).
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

export type GraphNode = Schemas['GraphNode'];
export type GraphNodeType = GraphNode['type'];
export type GraphEdge = Schemas['GraphEdge'];
/** GET /api/graph */
export type Graph = Schemas['Graph'];
/** GET /api/graph/blast-radius */
export type BlastRadius = Schemas['BlastRadius'];
export type NotifyTeam = Schemas['NotifyTeam'];
/** GET /api/graph/attack-paths */
export type AttackPath = Schemas['AttackPath'];

export type ChatTurn = Schemas['ChatTurn'];
export type ChatContext = Schemas['ChatContext'];
export type ChatRequest = Schemas['ChatRequest'];
export type ChatCitation = Schemas['ChatCitation'];
export type PlanStep = Schemas['PlanStep'];
export type ChatResponse = Schemas['ChatResponse'];
export type DraftPayload = Schemas['DraftPayload'];
export type Draft = Schemas['Draft'];
export type DraftConfirmed = Schemas['DraftConfirmed'];
