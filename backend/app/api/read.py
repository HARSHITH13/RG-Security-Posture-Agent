"""Read endpoints: me, overview, findings, advisories, matches, graph. Every query runs inside the caller's RLS scope."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.context import RequestContext, require, scope_rgs
from app.api.schemas import (
    Advisory,
    AreaKey,
    AttackPath,
    BlastRadius,
    Confidence,
    Finding,
    FindingStatus,
    Graph,
    HeatmapArea,
    HeatmapCell,
    Match,
    Me,
    Overview,
    OverviewSummary,
    Readiness,
    Severity,
)
from app.db import queries
from app.db.session import scoped
from app.services import graph_service

router = APIRouter(prefix="/api", tags=["posture"])

Viewer = Annotated[RequestContext, Depends(require("Viewer"))]
RgFilter = Annotated[str | None, Query(max_length=8000, description="Comma-separated RG ids within the caller's scope")]
FOCUS_PATTERN = r"^(advisory|cve|component|rg|module|repo|resource|finding|team):[^\x00-\x1f]{1,500}$"

AREAS: list[tuple[AreaKey, str, str]] = [
    ("APP", "Application code", "OWASP Top 10 flaws in source"),
    ("DEP", "Dependencies & supply chain", "Unpinned, outdated, untrusted"),
    ("CFG", "Secrets, crypto & misconfiguration", "Credentials (A07), weak crypto/TLS (A02), insecure defaults (A05)"),
    ("THREAT", "Emerging threat exposure", "Matched to today's reports"),
]
READINESS: dict[str, Readiness] = {"at_risk": "At risk", "watch": "Watch", "healthy": "Healthy"}


@router.get("/me", response_model=Me)
def me(ctx: Viewer) -> Me:
    return Me(name=ctx.name, upn=ctx.upn, tenant_id=str(ctx.tenant_id), roles=sorted(ctx.roles))


@router.get("/overview", response_model=Overview)
def overview(ctx: Viewer, rgs: RgFilter = None) -> Overview:
    with scoped("app", ctx.tenant_id, scope_rgs(ctx, rgs)) as conn:
        data = queries.overview(conn)
    posture, extra = data["posture"], data["extra"]
    by_key = {(c.area, c.module): c for c in posture.cells}
    areas = [
        HeatmapArea(key=key, name=name, desc=desc, cells=[
            HeatmapCell(module=m, status=by_key[(key, m)].status, score=by_key[(key, m)].score or 0,
                        count=by_key[(key, m)].count)
            for m in posture.modules if (key, m) in by_key])
        for key, name, desc in AREAS
    ]
    return Overview(
        score=posture.score, readiness=READINESS[posture.readiness], modules=posture.modules, areas=areas,
        summary=OverviewSummary(open_findings=posture.summary["open_findings"],
                                advisories_today=extra["advisories_today"],
                                zero_day_matches=posture.summary["zero_day_matches"], components=extra["components"]),
        scan=data["scan"], ingest_health=data["ingest_health"])


@router.get("/findings", response_model=list[Finding])
def findings(
    ctx: Viewer,
    area: AreaKey | None = None,
    repository: Annotated[UUID | None, Query(description="Repository (project) id")] = None,
    module: Annotated[str | None, Query(max_length=200)] = None,
    severity: Severity | None = None,
    status: FindingStatus | None = None,
    page: Annotated[int, Query(ge=1, le=1000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=500)] = 200,
    rgs: RgFilter = None,
) -> list[dict[str, Any]]:
    with scoped("app", ctx.tenant_id, scope_rgs(ctx, rgs)) as conn:
        return queries.findings(conn, area=area, module=module, severity=severity, status=status, limit=page_size,
                                offset=(page - 1) * page_size, repository=repository)


@router.get("/advisories", response_model=list[Advisory])
def advisories(
    ctx: Viewer,
    since: datetime | None = None,
    zero_day: bool | None = None,
    has_cve: bool | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[dict[str, Any]]:
    with scoped("app", ctx.tenant_id, list(ctx.rg_ids)) as conn:
        return queries.advisories(conn, since=since, zero_day=zero_day, has_cve=has_cve, limit=limit)


@router.get("/matches", response_model=list[Match])
def matches(
    ctx: Viewer,
    module: Annotated[str | None, Query(max_length=200)] = None,
    confidence: Confidence | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 500,
    rgs: RgFilter = None,
) -> list[dict[str, Any]]:
    with scoped("app", ctx.tenant_id, scope_rgs(ctx, rgs)) as conn:
        return queries.matches(conn, module=module, confidence=confidence, limit=limit)


@router.get("/graph", response_model=Graph, response_model_by_alias=True)
def graph(
    ctx: Viewer,
    focus: Annotated[str | None, Query(pattern=FOCUS_PATTERN, max_length=520,
                                       description="advisory:<id> | cve:<CVE> | component:<purl@version> | rg:<arm id> |"
                                                   " module:<id> | repo:<id> | resource:<key> | finding:<id> | team:<name>")
                     ] = None,
    depth: Annotated[int, Query(ge=1, le=3, description="Hops around the focus node")] = 2,
    at: Annotated[datetime | None, Query(description="Show the graph as it was at this time")] = None,
    limit: Annotated[int, Query(ge=10, le=500, description="Max nodes in the view")] = 200,
    rgs: RgFilter = None,
) -> dict[str, Any]:
    with scoped("app", ctx.tenant_id, scope_rgs(ctx, rgs)) as conn:
        if focus is None:
            return graph_service.default_view(conn, at=at, limit=limit)
        view = graph_service.focus_view(conn, focus, depth=depth, at=at, limit=limit)
    if view is None:
        raise HTTPException(status_code=404, detail="Focus node not found")
    return view


@router.get("/graph/blast-radius", response_model=BlastRadius, response_model_by_alias=True)
def blast_radius(
    ctx: Viewer,
    advisory: UUID | None = None,
    cve: Annotated[str | None, Query(pattern=r"^CVE-\d{4}-\d{4,7}$")] = None,
    at: datetime | None = None,
    rgs: RgFilter = None,
) -> dict[str, Any]:
    if (advisory is None) == (cve is None):
        raise HTTPException(status_code=422, detail="Provide exactly one of advisory or cve")
    focus = f"advisory:{advisory}" if advisory is not None else f"cve:{cve}"
    with scoped("app", ctx.tenant_id, scope_rgs(ctx, rgs)) as conn:
        result = graph_service.blast_radius(conn, focus, at=at)
    if result is None:
        raise HTTPException(status_code=404, detail="Advisory or CVE not found in scope")
    return result


@router.get("/graph/attack-paths", response_model=list[AttackPath], response_model_by_alias=True)
def attack_paths(
    ctx: Viewer,
    rg: Annotated[UUID | None, Query(description="Only paths through this resource group")] = None,
    at: datetime | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    rgs: RgFilter = None,
) -> list[dict[str, Any]]:
    with scoped("app", ctx.tenant_id, scope_rgs(ctx, rgs)) as conn:
        return graph_service.attack_paths(conn, rg, at=at, limit=limit)
