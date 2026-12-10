"""API response/request models (03-detailed-design section 3). These generate ``openapi.json`` and the SPA types."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

AreaKey = Literal["APP", "DEP", "CFG", "THREAT"]
CellStatus = Literal["ok", "risk", "gap", "na"]
Readiness = Literal["At risk", "Watch", "Healthy"]
Severity = Literal["critical", "high", "medium", "low"]
Confidence = Literal["high", "medium", "low"]
Verdict = Literal["affected", "not_affected", "unknown"]
FindingStatus = Literal["open", "fixed", "suppressed"]
SourceKind = Literal["local", "github", "azure"]
ScanStatusValue = Literal["queued", "running", "succeeded", "failed"]
IngestStatusValue = Literal["running", "succeeded", "failed", "not_modified"]


class Me(BaseModel):
    name: str
    upn: str
    tenant_id: str
    roles: list[str]


class HeatmapCell(BaseModel):
    module: str
    status: CellStatus
    score: int
    count: int


class HeatmapArea(BaseModel):
    key: AreaKey
    name: str
    desc: str
    cells: list[HeatmapCell]


class OverviewSummary(BaseModel):
    open_findings: int
    advisories_today: int
    zero_day_matches: int
    components: int


class ScanInfo(BaseModel):
    target: str
    scanned_at: datetime


class IngestHealth(BaseModel):
    status: Literal["ok", "stale", "failed"]
    last_success_at: datetime | None
    last_error: str | None


class Overview(BaseModel):
    score: int
    readiness: Readiness
    modules: list[str]
    areas: list[HeatmapArea]
    summary: OverviewSummary
    scan: ScanInfo | None
    ingest_health: IngestHealth


class Finding(BaseModel):
    id: str
    status: FindingStatus
    rule_id: str
    area: AreaKey
    module: str
    repository_id: str
    repository: str
    severity: Severity
    confidence: Confidence
    title: str
    file: str
    line: int | None
    snippet: str | None
    owasp: str | None
    st011: str | None
    first_seen: datetime


class Advisory(BaseModel):
    id: str
    title: str
    url: str
    source_attribution: str
    cves: list[str]
    owasp: str | None
    is_zero_day: bool
    actively_exploited: bool
    severity: Severity | None
    first_seen: datetime
    summary: str


class MatchAdvisoryRef(BaseModel):
    id: str
    title: str
    url: str


class Match(BaseModel):
    id: str
    component: str
    version: str | None
    module: str
    resource: str | None
    advisory: MatchAdvisoryRef
    cves: list[str]
    is_zero_day: bool
    confidence: Confidence
    verdict: Verdict
    reason: str
    kind: Literal["advisory_match"]


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: SourceKind
    ref: str = Field(min_length=1, max_length=500)
    branch: str | None = Field(default=None, max_length=255, pattern=r"^[A-Za-z0-9._/-]+$")


class ScanAccepted(BaseModel):
    scan_id: str


class ScanStatus(BaseModel):
    id: str
    status: ScanStatusValue
    started_at: datetime
    finished_at: datetime | None
    duration_s: float | None
    stats: dict[str, Any]
    error_class: str | None


class IngestAccepted(BaseModel):
    run_id: str


class IngestRun(BaseModel):
    id: str
    run_key: str
    status: IngestStatusValue
    started_at: datetime
    finished_at: datetime | None
    stats: dict[str, Any]
    error_class: str | None


class Health(BaseModel):
    status: Literal["ok"]


GraphNodeType = Literal["advisory", "component", "module", "resource", "repo", "rg", "finding", "tenant",
                        "subscription", "st011", "owasp", "cve", "team"]


class GraphNode(BaseModel):
    id: str
    type: GraphNodeType
    label: str
    rg: str | None = None
    zero_day: bool | None = None
    props: dict[str, Any]


class GraphEdge(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_: str = Field(alias="from")
    to: str
    rel: str
    confidence: Confidence | None
    evidence: dict[str, Any] | None
    first_seen: datetime | None
    last_seen: datetime | None


class Graph(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    paths: list[list[str]]
    truncated: int = Field(default=0, description="Nodes left out because the view hit its node limit")


class GraphRef(BaseModel):
    id: str
    label: str


class NotifyTeam(BaseModel):
    id: str
    label: str
    contact: str | None
    owns: list[str]
    sources: list[str]


class GraphPath(BaseModel):
    nodes: list[str]
    edges: list[GraphEdge]


class BlastRadius(BaseModel):
    focus: str
    advisories: list[GraphRef]
    components: list[GraphRef]
    modules: list[GraphRef]
    repos: list[GraphRef]
    resources: list[GraphRef]
    rgs: list[GraphRef]
    teams: list[NotifyTeam]
    paths: list[GraphPath]


class AttackPathAdvisory(BaseModel):
    id: str
    label: str
    severity: Severity | None


class AttackPathEdge(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_: str = Field(alias="from")
    to: str
    rel: str
    confidence: Confidence | None
    evidence: dict[str, Any]


class AttackPath(BaseModel):
    path: list[str]
    score: float
    advisory: AttackPathAdvisory
    evidence: list[AttackPathEdge]
    modules: list[str]
    findings: list[str]


class ChatTurn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["user", "assistant"]
    content: str = Field(max_length=4000)


class ChatContext(BaseModel):
    model_config = ConfigDict(extra="forbid")

    area: AreaKey | None = None
    module: str | None = Field(default=None, max_length=200)


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str = Field(min_length=1, max_length=2000)
    history: list[ChatTurn] = Field(default_factory=list, max_length=8)
    context: ChatContext = Field(default_factory=ChatContext)


class ChatCitation(BaseModel):
    type: Literal["finding", "match", "advisory"]
    id: str
    label: str
    url: str | None


class PlanStep(BaseModel):
    step: str
    owner: str | None
    refs: list[str]


class ChatSections(BaseModel):
    confirmed: list[Finding]
    advisory_matches: list[Match]
    plan: list[PlanStep]


class DraftPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=200)
    description: str = Field(max_length=6000)
    severity: Severity | None = None
    refs: list[str] = Field(default_factory=list, max_length=50)


class ChatAction(BaseModel):
    kind: Literal["draft_ticket"]
    payload: DraftPayload


class ChatResponse(BaseModel):
    answer_markdown: str
    mode: Literal["command", "llm", "fallback"]
    sections: ChatSections
    citations: list[ChatCitation]
    actions: list[ChatAction]


class DraftCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["ticket"]
    payload: DraftPayload


class Draft(BaseModel):
    id: str
    kind: Literal["ticket", "pr"]
    status: Literal["draft", "confirmed", "rejected"]
    payload: DraftPayload
    external_ref: str | None
    created_at: datetime


class DraftConfirmed(BaseModel):
    id: str
    status: Literal["confirmed"]
    external_ref: str
