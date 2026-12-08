"""Read models for the REST API (parameterised SQL only). Connections come from ``app.db.session.scoped`` so RLS
filters every row by the caller's tenant and resource groups."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import Connection, text

from app.db import repo
from app.engines.scoring.posture import load_scoring_config

INGEST_STALE_AFTER = timedelta(hours=26)
SOURCE_ATTRIBUTION = {
    "thn": "Source: The Hacker News",
    "kev": "Source: CISA Known Exploited Vulnerabilities catalog",
    "ghsa": "Source: GitHub Advisory Database",
}


def owasp_label(owasp_id: str | None, name: str | None) -> str | None:
    if not owasp_id:
        return None
    return f"{owasp_id}:2021 {name}" if name else f"{owasp_id}:2021"


def overview(conn: Connection) -> dict[str, Any]:
    result, extra = repo.posture(conn)
    return {"posture": result, "extra": extra, "scan": latest_scan(conn), "ingest_health": ingest_health(conn)}


def latest_scan(conn: Connection) -> dict[str, Any] | None:
    row = conn.execute(text(
        "SELECT r.display_name, sr.finished_at FROM scan_run sr"
        " JOIN code_source cs ON cs.id = sr.code_source_id"
        " LEFT JOIN repository r ON r.code_source_id = cs.id"
        " WHERE sr.status = 'succeeded' ORDER BY sr.finished_at DESC LIMIT 1")).first()
    if row is None:
        return None
    return {"target": row[0] or "source", "scanned_at": row[1]}


def ingest_health(conn: Connection, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    last = conn.execute(text("SELECT status, error_class FROM ingest_run ORDER BY started_at DESC LIMIT 1")).first()
    last_success = conn.execute(text(
        "SELECT max(finished_at) FROM ingest_run WHERE status IN ('succeeded', 'not_modified')")).scalar_one()
    if last is not None and last[0] == "failed":
        status = "failed"
    elif last_success is None or now - last_success > INGEST_STALE_AFTER:
        status = "stale"
    else:
        status = "ok"
    return {"status": status, "last_success_at": last_success,
            "last_error": last[1] if last is not None and last[0] == "failed" else None}


def findings(conn: Connection, *, area: str | None, module: str | None, severity: str | None, status: str | None,
             limit: int, offset: int, repository: UUID | None = None,
             repository_name: str | None = None) -> list[dict[str, Any]]:
    rows = conn.execute(text(
        "SELECT f.id, f.status, f.rule_id, r.area, m.name AS module, m.repository_id, repo.display_name AS repository,"
        " f.severity, f.confidence, r.title, f.file, f.line,"
        " f.snippet, r.owasp_id, o.name AS owasp_name, r.st011_id, f.first_seen FROM finding f"
        " JOIN rule r ON r.id = f.rule_id JOIN module m ON m.id = f.module_id"
        " JOIN repository repo ON repo.id = m.repository_id"
        " LEFT JOIN owasp_category o ON o.id = r.owasp_id"
        " WHERE (CAST(:area AS text) IS NULL OR r.area = :area)"
        " AND (CAST(:repository AS uuid) IS NULL OR m.repository_id = :repository)"
        " AND (CAST(:repository_name AS text) IS NULL OR repo.display_name = :repository_name)"
        " AND (CAST(:module AS text) IS NULL OR m.name = :module)"
        " AND (CAST(:severity AS text) IS NULL OR f.severity = :severity)"
        " AND (CASE WHEN CAST(:status AS text) IS NULL THEN f.status <> 'fixed' ELSE f.status = :status END)"
        " ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,"
        " f.first_seen DESC, f.id LIMIT :limit OFFSET :offset"),
        {"area": area, "repository": repository, "repository_name": repository_name, "module": module,
         "severity": severity, "status": status, "limit": limit, "offset": offset}).mappings().all()
    return [{
        "id": str(r["id"]), "status": r["status"], "rule_id": r["rule_id"], "area": r["area"], "module": r["module"],
        "repository_id": str(r["repository_id"]), "repository": r["repository"],
        "severity": r["severity"], "confidence": r["confidence"], "title": r["title"], "file": r["file"],
        "line": r["line"], "snippet": r["snippet"] or None, "owasp": owasp_label(r["owasp_id"], r["owasp_name"]),
        "st011": r["st011_id"], "first_seen": r["first_seen"],
    } for r in rows]


def advisories(conn: Connection, *, since: datetime | None, zero_day: bool | None, has_cve: bool | None,
               limit: int) -> list[dict[str, Any]]:
    rows = conn.execute(text(
        "SELECT a.id, a.source, a.title, a.url, a.summary, a.owasp_id, o.name AS owasp_name, a.is_zero_day,"
        " a.actively_exploited, a.severity, a.first_seen_at,"
        " COALESCE(array_agg(ac.cve_id ORDER BY ac.cve_id) FILTER (WHERE ac.cve_id IS NOT NULL), '{}') AS cves"
        " FROM advisory a LEFT JOIN advisory_cve ac ON ac.advisory_id = a.id"
        " LEFT JOIN owasp_category o ON o.id = a.owasp_id"
        " WHERE (CAST(:since AS timestamptz) IS NULL OR a.first_seen_at >= :since)"
        " AND (CAST(:zero_day AS boolean) IS NULL OR a.is_zero_day = :zero_day)"
        " GROUP BY a.id, o.name"
        " HAVING (CAST(:has_cve AS boolean) IS NULL OR (count(ac.cve_id) > 0) = :has_cve)"
        " ORDER BY a.first_seen_at DESC, a.id LIMIT :limit"),
        {"since": since, "zero_day": zero_day, "has_cve": has_cve, "limit": limit}).mappings().all()
    return [{
        "id": str(r["id"]), "title": r["title"], "url": r["url"],
        "source_attribution": SOURCE_ATTRIBUTION.get(r["source"], f"Source: {r['source']}"),
        "cves": list(r["cves"]), "owasp": owasp_label(r["owasp_id"], r["owasp_name"]), "is_zero_day": r["is_zero_day"],
        "actively_exploited": r["actively_exploited"], "severity": r["severity"], "first_seen": r["first_seen_at"],
        "summary": r["summary"],
    } for r in rows]


def matches(conn: Connection, *, module: str | None, confidence: str | None, limit: int,
            repository_name: str | None = None) -> list[dict[str, Any]]:
    systems_module = load_scoring_config().systems_module
    rows = conn.execute(text(
        "SELECT mt.id, c.name AS component, cu.version, COALESCE(m.name, :systems) AS module, cu.resource_name,"
        " repo.display_name AS repository,"
        " a.id AS advisory_id, a.title, a.url, mt.is_zero_day, mt.confidence, mt.verdict, mt.reason,"
        " ARRAY(SELECT ac.cve_id FROM advisory_cve ac WHERE ac.advisory_id = a.id ORDER BY ac.cve_id) AS cves"
        " FROM match mt JOIN advisory a ON a.id = mt.advisory_id"
        " JOIN component_use cu ON cu.id = mt.component_use_id JOIN component c ON c.id = cu.component_id"
        " LEFT JOIN module m ON m.id = cu.module_id"
        " LEFT JOIN repository repo ON repo.id = m.repository_id"
        " WHERE mt.status = 'open'"
        " AND (CAST(:module AS text) IS NULL OR COALESCE(m.name, :systems) = :module)"
        " AND (CAST(:repository_name AS text) IS NULL OR repo.display_name = :repository_name)"
        " AND (CAST(:confidence AS text) IS NULL OR mt.confidence = :confidence)"
        " ORDER BY mt.is_zero_day DESC,"
        " CASE mt.confidence WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, mt.first_seen DESC, mt.id"
        " LIMIT :limit"),
        {"systems": systems_module, "module": module, "repository_name": repository_name, "confidence": confidence,
         "limit": limit}).mappings().all()
    return [{
        "id": str(r["id"]), "component": r["component"], "version": r["version"], "module": r["module"],
        "repository": r["repository"], "resource": r["resource_name"],
        "advisory": {"id": str(r["advisory_id"]), "title": r["title"], "url": r["url"]},
        "cves": list(r["cves"]), "is_zero_day": r["is_zero_day"], "confidence": r["confidence"],
        "verdict": r["verdict"], "reason": r["reason"], "kind": "advisory_match",
    } for r in rows]


def graph(conn: Connection, *, match_limit: int, finding_limit: int) -> dict[str, Any]:
    """Relationship graph derived from the relational tables (until the graph updater fills graph_node/graph_edge).
    Edges point along the blast radius: advisory -> component -> module/resource -> repo/RG, and module -> finding."""
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    paths: list[list[str]] = []

    def node(node_id: str, type_: str, label: str, **extra: Any) -> str:
        current = nodes.setdefault(node_id, {"id": node_id, "type": type_, "label": label, "props": {}})
        for key, value in extra.items():
            if value is not None and value is not False:
                current[key] = value
        return node_id

    def edge(src: str, dst: str, rel: str, *, confidence: str | None = None, evidence: dict[str, Any] | None = None,
             first_seen: datetime | None = None, last_seen: datetime | None = None) -> None:
        key = (src, dst, rel)
        if key not in edges:
            edges[key] = {"from": src, "to": dst, "rel": rel, "confidence": confidence, "evidence": evidence,
                          "first_seen": first_seen, "last_seen": last_seen}

    match_rows = conn.execute(text(
        "SELECT a.id AS advisory_id, a.title, a.is_zero_day AS advisory_zero_day, mt.is_zero_day, mt.confidence,"
        " mt.verdict, mt.reason, mt.first_seen, mt.last_seen, c.id AS component_id, c.name AS component, cu.version,"
        " m.id AS module_id, m.name AS module, repo.id AS repo_id, repo.display_name AS repo,"
        " ar.id AS resource_id, COALESCE(ar.name, cu.resource_name) AS resource, ar.type AS resource_type,"
        " rg.id AS rg_id, rg.name AS rg"
        " FROM match mt JOIN advisory a ON a.id = mt.advisory_id"
        " JOIN component_use cu ON cu.id = mt.component_use_id JOIN component c ON c.id = cu.component_id"
        " LEFT JOIN module m ON m.id = cu.module_id LEFT JOIN repository repo ON repo.id = m.repository_id"
        " LEFT JOIN azure_resource ar ON ar.id = cu.resource_id LEFT JOIN resource_group rg ON rg.id = ar.rg_id"
        " WHERE mt.status = 'open'"
        " ORDER BY mt.is_zero_day DESC, CASE mt.confidence WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END,"
        " mt.first_seen DESC, mt.id LIMIT :limit"), {"limit": match_limit}).mappings().all()
    for r in match_rows:
        adv = node(f"advisory:{r['advisory_id']}", "advisory", r["title"],
                   zero_day=bool(r["is_zero_day"] or r["advisory_zero_day"]))
        comp = node(f"component:{r['component_id']}", "component", r["component"])
        edge(adv, comp, "affects", confidence=r["confidence"],
             evidence={"version": r["version"], "verdict": r["verdict"], "reason": r["reason"]},
             first_seen=r["first_seen"], last_seen=r["last_seen"])
        path = [adv, comp]
        if r["module_id"] is not None:
            mod = node(f"module:{r['module_id']}", "module", r["module"])
            edge(comp, mod, "used_by", evidence={"version": r["version"]})
            repo_node = node(f"repo:{r['repo_id']}", "repo", r["repo"])
            edge(mod, repo_node, "part_of")
            path += [mod, repo_node]
        elif r["resource"] is not None:
            res_id = f"resource:{r['resource_id'] or r['resource']}"
            label = f"{r['resource_type'].rsplit('/', 1)[-1]} · {r['resource']}" if r["resource_type"] else r["resource"]
            res = node(res_id, "resource", label, rg=r["rg"])
            edge(comp, res, "runs_on", evidence={"version": r["version"]})
            path.append(res)
            if r["rg_id"] is not None:
                rg_node = node(f"rg:{r['rg_id']}", "rg", r["rg"])
                edge(res, rg_node, "in")
                path.append(rg_node)
        paths.append(path)

    for r in conn.execute(text(
            "SELECT m.id, m.name, repo.id AS repo_id, repo.display_name AS repo FROM module m"
            " JOIN repository repo ON repo.id = m.repository_id ORDER BY repo.display_name, m.name")).mappings():
        mod = node(f"module:{r['id']}", "module", r["name"])
        edge(mod, node(f"repo:{r['repo_id']}", "repo", r["repo"]), "part_of")

    for r in conn.execute(text(
            "SELECT f.id, f.rule_id, f.module_id, m.name AS module, f.severity, f.confidence, f.file, f.line,"
            " f.first_seen, f.last_seen, r.title FROM finding f JOIN rule r ON r.id = f.rule_id"
            " JOIN module m ON m.id = f.module_id WHERE f.status = 'open' AND f.severity IN ('critical', 'high')"
            " ORDER BY CASE f.severity WHEN 'critical' THEN 0 ELSE 1 END, f.first_seen DESC, f.id LIMIT :limit"),
            {"limit": finding_limit}).mappings():
        mod = node(f"module:{r['module_id']}", "module", r["module"])
        fnd = node(f"finding:{r['id']}", "finding", f"{r['rule_id']} {r['title']}",
                   props={"severity": r["severity"], "file": r["file"], "line": r["line"]})
        edge(mod, fnd, "has", confidence=r["confidence"], evidence={"file": r["file"], "line": r["line"]},
             first_seen=r["first_seen"], last_seen=r["last_seen"])

    return {"nodes": list(nodes.values()), "edges": list(edges.values()), "paths": paths}


def scan_run(conn: Connection, scan_id: UUID) -> dict[str, Any] | None:
    row = conn.execute(text(
        "SELECT sr.id, sr.status, sr.started_at, sr.finished_at, sr.stats, sr.error_class FROM scan_run sr"
        " JOIN code_source cs ON cs.id = sr.code_source_id WHERE sr.id = :id"), {"id": scan_id}).mappings().first()
    if row is None:
        return None
    duration = (row["finished_at"] - row["started_at"]).total_seconds() if row["finished_at"] else None
    return {"id": str(row["id"]), "status": row["status"], "started_at": row["started_at"],
            "finished_at": row["finished_at"], "duration_s": duration, "stats": dict(row["stats"]),
            "error_class": row["error_class"]}


def ingest_runs(conn: Connection, limit: int) -> list[dict[str, Any]]:
    rows = conn.execute(text(
        "SELECT id, run_key, status, started_at, finished_at, source_stats, error_class FROM ingest_run"
        " ORDER BY started_at DESC LIMIT :limit"), {"limit": limit}).mappings().all()
    return [{"id": str(r["id"]), "run_key": r["run_key"], "status": r["status"], "started_at": r["started_at"],
             "finished_at": r["finished_at"], "stats": dict(r["source_stats"]), "error_class": r["error_class"]}
            for r in rows]


def last_manual_ingest_at(conn: Connection) -> datetime | None:
    return conn.execute(text("SELECT max(started_at) FROM ingest_run WHERE run_key LIKE 'manual-%'")).scalar_one()
