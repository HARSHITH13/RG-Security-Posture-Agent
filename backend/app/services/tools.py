"""Shared read-only tool layer used by the chat copilot (and the MCP server in Phase 3). Every function takes an
RLS-scoped connection, so results are always limited to the caller's tenant and resource groups."""

from __future__ import annotations

from typing import Any

from sqlalchemy import Connection

from app.db import queries
from app.engines.scanner.rules import load_catalog

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def remediation(rule_id: str) -> str | None:
    rule = load_catalog().get(rule_id)
    return rule.remediation if rule else None


def posture_summary(conn: Connection) -> dict[str, Any]:
    data = queries.overview(conn)
    p = data["posture"]
    gaps = [{"area": c.area, "module": c.module, "status": c.status, "score": c.score, "reasons": c.reasons[:3]}
            for c in sorted(p.cells, key=lambda c: (c.status != "gap", c.score if c.score is not None else 100))
            if c.status in ("gap", "risk")][:10]
    return {"score": p.score, "readiness": p.readiness, "capped_by_zero_day": p.capped,
            "summary": {**p.summary, **data["extra"]}, "top_gaps": gaps,
            "ingest_health": data["ingest_health"]["status"]}


def list_findings(conn: Connection, *, area: str | None = None, module: str | None = None,
                  repository: str | None = None, severity_min: str | None = None,
                  limit: int = 10) -> list[dict[str, Any]]:
    rows = queries.findings(conn, area=area, module=module, repository_name=repository, severity=None, status="open",
                            limit=500, offset=0)
    if not rows and module and not repository:
        # Users often name the project (repository) rather than a module inside it.
        rows = queries.findings(conn, area=area, module=None, repository_name=module, severity=None, status="open",
                                limit=500, offset=0)
    floor = SEVERITY_RANK.get(severity_min or "low", 0)
    rows = [r for r in rows if SEVERITY_RANK[r["severity"]] >= floor and r["confidence"] != "low"]
    return rows[: max(1, min(limit, 50))]


def list_matches(conn: Connection, *, module: str | None = None, repository: str | None = None,
                 zero_day_only: bool = False, component: str | None = None, limit: int = 10) -> list[dict[str, Any]]:
    rows = queries.matches(conn, module=module, repository_name=repository, confidence=None, limit=500)
    if not rows and module and not repository:
        rows = queries.matches(conn, module=None, repository_name=module, confidence=None, limit=500)
    rows = [r for r in rows if r["verdict"] != "not_affected" and r["confidence"] != "low"]
    if zero_day_only:
        rows = [r for r in rows if r["is_zero_day"]]
    if component:
        needle = component.lower()
        rows = [r for r in rows if needle in r["component"].lower()]
    return rows[: max(1, min(limit, 50))]


def list_advisories(conn: Connection, *, zero_day: bool | None = None, limit: int = 5) -> list[dict[str, Any]]:
    return queries.advisories(conn, since=None, zero_day=zero_day, has_cve=None, limit=max(1, min(limit, 20)))
