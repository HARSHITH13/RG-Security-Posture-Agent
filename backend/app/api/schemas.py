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
