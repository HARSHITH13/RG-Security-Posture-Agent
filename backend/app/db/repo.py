"""Data access (parameterised SQL only). All functions expect a connection from ``app.db.session.scoped``."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import Connection, text

from app.core.models import (
    Advisory,
    AffectedProduct,
    ComponentUse,
    Confidence,
    CveFacts,
    Finding,
    Match,
    ScanResult,
    Severity,
)
from app.engines.scanner.rules import load_catalog, load_yaml_rules_file
from app.engines.scoring.posture import Posture, compute_posture

BLAST_RADIUS_RULES = [("affects", "fwd"), ("depends_on", "rev"), ("runs_or_uses", "rev"), ("contains", "rev"),
                      ("linked_to", "fwd")]


def _j(value: Any) -> str:
    return json.dumps(value, default=str)


# --------------------------------------------------------------------------------------------------- reference data
def sync_reference_data(conn: Connection) -> None:
    owasp = load_yaml_rules_file("owasp-cwe-map.yaml")["owasp_names"]
    for oid, name in owasp.items():
        conn.execute(text("INSERT INTO owasp_category (id, name) VALUES (:id, :name) "
                          "ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name"), {"id": oid, "name": name})
    for item in load_yaml_rules_file("st011-map.yaml")["st011"]:
        conn.execute(text("INSERT INTO st011_rule (id, title) VALUES (:id, :title) "
                          "ON CONFLICT (id) DO UPDATE SET title = EXCLUDED.title"), item)
    for rule in load_catalog().values():
        conn.execute(text(
            "INSERT INTO rule (id, area, title, severity, owasp_id, st011_id, cwe, confidence, remediation, version) "
            "VALUES (:id, :area, :title, :severity, :owasp, :st011, :cwe, :confidence, :remediation, :version) "
            "ON CONFLICT (id) DO UPDATE SET area = EXCLUDED.area, title = EXCLUDED.title, severity = EXCLUDED.severity,"
            " owasp_id = EXCLUDED.owasp_id, st011_id = EXCLUDED.st011_id, cwe = EXCLUDED.cwe,"
            " confidence = EXCLUDED.confidence, remediation = EXCLUDED.remediation, version = EXCLUDED.version"),
            {"id": rule.id, "area": rule.area.value, "title": rule.title, "severity": rule.severity.value,
             "owasp": rule.owasp_id, "st011": rule.st011_id, "cwe": rule.cwe, "confidence": rule.confidence.value,
             "remediation": rule.remediation, "version": rule.version})
    for rel, direction in BLAST_RADIUS_RULES:
        conn.execute(text("INSERT INTO traversal_rule (purpose, rel, direction) VALUES ('blast_radius', :r, :d) "
                          "ON CONFLICT DO NOTHING"), {"r": rel, "d": direction})


# --------------------------------------------------------------------------------------------------------- tenancy
def bootstrap_tenant(conn: Connection, tenant_name: str, subscription_arm_id: str, rg_names: list[str]
                     ) -> tuple[UUID, list[UUID]]:
    """Create (or reuse) a tenant with a subscription and resource groups. Owner role; sets its own context."""
    row = conn.execute(text("SELECT id FROM tenant WHERE name = :n"), {"n": tenant_name}).first()
    tenant_id = row[0] if row else conn.execute(
        text("INSERT INTO tenant (name) VALUES (:n) RETURNING id"), {"n": tenant_name}).scalar_one()
    conn.execute(text("SELECT set_config('app.tenant_id', :t, true), set_config('app.all_rgs', 'on', true)"),
                 {"t": str(tenant_id)})
    sub_id = conn.execute(text(
        "INSERT INTO subscription (tenant_id, arm_id, name) VALUES (:t, :arm, :name) "
        "ON CONFLICT (arm_id) DO UPDATE SET name = EXCLUDED.name RETURNING id"),
        {"t": tenant_id, "arm": subscription_arm_id, "name": subscription_arm_id.rsplit("/", 1)[-1]}).scalar_one()
    rg_ids: list[UUID] = []
    for name in rg_names:
        arm_id = f"{subscription_arm_id}/resourceGroups/{name}"
        existing = conn.execute(text("SELECT id FROM resource_group WHERE arm_id = :a"), {"a": arm_id}).first()
        if existing:
            rg_ids.append(existing[0])
            continue
        rg_id = conn.execute(text("SELECT gen_random_uuid()")).scalar_one()
        conn.execute(text(
            "INSERT INTO resource_group (tenant_id, id, subscription_id, arm_id, name, rg_ids) "
            "VALUES (:t, :id, :s, :a, :n, ARRAY[CAST(:id AS uuid)])"),
            {"t": tenant_id, "id": rg_id, "s": sub_id, "a": arm_id, "n": name})
        rg_ids.append(rg_id)
    return tenant_id, rg_ids


def resource_groups(conn: Connection) -> list[dict[str, Any]]:
    rows = conn.execute(text("SELECT id, name, arm_id FROM resource_group ORDER BY name")).mappings().all()
    return [dict(r) for r in rows]


# ------------------------------------------------------------------------------------------------------------ scans
def upsert_code_source(conn: Connection, tenant_id: UUID, kind: str, ref: str, rg_ids: list[UUID],
                       actor_oid: str) -> UUID:
    return conn.execute(text(
        "INSERT INTO code_source (tenant_id, kind, ref, rg_ids, created_by_oid) VALUES (:t, :k, :r, :rgs, :oid) "
        "ON CONFLICT (tenant_id, kind, ref) DO UPDATE SET rg_ids = EXCLUDED.rg_ids, updated_at = now() RETURNING id"),
        {"t": tenant_id, "k": kind, "r": ref, "rgs": rg_ids, "oid": actor_oid}).scalar_one()


def upsert_repository(conn: Connection, tenant_id: UUID, source_id: UUID, name: str, rg_ids: list[UUID]) -> UUID:
    return conn.execute(text(
        "INSERT INTO repository (tenant_id, code_source_id, display_name, rg_ids) VALUES (:t, :s, :n, :rgs) "
        "ON CONFLICT (tenant_id, code_source_id) DO UPDATE SET display_name = EXCLUDED.display_name,"
        " rg_ids = EXCLUDED.rg_ids, updated_at = now() RETURNING id"),
        {"t": tenant_id, "s": source_id, "n": name, "rgs": rg_ids}).scalar_one()


def start_scan_run(conn: Connection, tenant_id: UUID, source_id: UUID, actor_oid: str, status: str = "running") -> UUID:
    return conn.execute(text(
        "INSERT INTO scan_run (tenant_id, code_source_id, status, triggered_by_oid) VALUES (:t, :s, :st, :o) "
        "RETURNING id"), {"t": tenant_id, "s": source_id, "st": status, "o": actor_oid}).scalar_one()


def mark_scan_running(conn: Connection, scan_id: UUID) -> UUID:
    """Move a queued scan to running and return its code source id."""
    return conn.execute(text("UPDATE scan_run SET status = 'running', started_at = now(), updated_at = now() "
                             "WHERE id = :id RETURNING code_source_id"), {"id": scan_id}).scalar_one()


def finish_scan_run(conn: Connection, scan_id: UUID, status: str, stats: dict[str, Any],
                    error_class: str | None = None) -> None:
    conn.execute(text("UPDATE scan_run SET status = :st, stats = CAST(:stats AS jsonb), finished_at = now(),"
                      " error_class = :e, updated_at = now() WHERE id = :id"),
                 {"st": status, "stats": _j(stats), "e": error_class, "id": scan_id})


def previous_hashes(conn: Connection, repo_id: UUID) -> dict[str, str] | None:
    rows = conn.execute(text("SELECT path, sha256 FROM file_hash_cache WHERE repository_id = :r"), {"r": repo_id}).all()
    return {p: h for p, h in rows} if rows else None


def active_suppressions(conn: Connection) -> set[str]:
    rows = conn.execute(text("SELECT fingerprint FROM suppression WHERE expires_at > now()")).all()
    return {r[0] for r in rows}


def _use_key(repo_id: UUID, c: ComponentUse) -> str:
    raw = "|".join([str(repo_id), c.purl, c.version or "", c.module or "", c.resource or "",
                    str((c.evidence or {}).get("file", ""))])
    return hashlib.sha256(raw.encode()).hexdigest()


def persist_scan(conn: Connection, tenant_id: UUID, repo_id: UUID, scan_id: UUID, result: ScanResult,
                 rg_ids: list[UUID]) -> dict[str, int]:
    from app.engines.scoring.posture import assessed_from_scan

    assessed = assessed_from_scan(result)
    module_ids: dict[str, UUID] = {}
    for mod in result.modules:
        module_ids[mod.name] = conn.execute(text(
            "INSERT INTO module (tenant_id, repository_id, name, path, language, assessed_areas, rg_ids) "
            "VALUES (:t, :r, :n, :p, :l, :a, :rgs) ON CONFLICT (tenant_id, repository_id, path) DO UPDATE SET "
            "name = EXCLUDED.name, language = EXCLUDED.language, assessed_areas = EXCLUDED.assessed_areas,"
            " rg_ids = EXCLUDED.rg_ids, updated_at = now() RETURNING id"),
            {"t": tenant_id, "r": repo_id, "n": mod.name, "p": mod.path, "l": mod.language,
             "a": sorted(assessed.get(mod.name, set())), "rgs": rg_ids}).scalar_one()

    catalog = load_catalog()
    reported: set[tuple[UUID, str]] = set()
    new = 0
    for f in result.findings:
        mid = module_ids[f.module]
        reported.add((mid, f.fingerprint))
        inserted = conn.execute(text(
            "INSERT INTO finding (tenant_id, scan_run_id, module_id, rule_id, severity, confidence, file, line, snippet,"
            " message, fingerprint, evidence, status, rg_ids) VALUES (:t, :scan, :m, :rule, :sev, :conf, :file, :line,"
            " :snip, :msg, :fp, CAST(:ev AS jsonb), :st, :rgs) ON CONFLICT (tenant_id, module_id, fingerprint) DO UPDATE"
            " SET scan_run_id = EXCLUDED.scan_run_id, severity = EXCLUDED.severity, confidence = EXCLUDED.confidence,"
            " line = EXCLUDED.line, snippet = EXCLUDED.snippet, message = EXCLUDED.message, evidence = EXCLUDED.evidence,"
            " status = EXCLUDED.status, last_seen = now(), rg_ids = EXCLUDED.rg_ids, updated_at = now()"
            " RETURNING (xmax = 0)"),
            {"t": tenant_id, "scan": scan_id, "m": mid, "rule": f.rule_id, "sev": f.severity.value,
             "conf": f.confidence.value, "file": f.file, "line": f.line, "snip": f.snippet[:160],
             "msg": f.message[:500], "fp": f.fingerprint, "ev": _j(f.evidence), "st": f.status,
             "rgs": rg_ids}).scalar_one()
        new += int(bool(inserted))

    # Fixed / carried-forward findings for this repository.
    existing = conn.execute(text(
        "SELECT f.id, f.module_id, f.fingerprint, f.file, f.rule_id FROM finding f JOIN module m ON m.id = f.module_id"
        " WHERE m.repository_id = :r AND f.status IN ('open', 'suppressed')"), {"r": repo_id}).all()
    current_files = set(result.file_hashes)
    fixed = carried = 0
    for fid, mid, fp, file, rule_id in existing:
        if (mid, fp) in reported:
            continue
        covered = (result.changed_files is None or file in result.changed_files or file not in current_files
                   or catalog[rule_id].area.value == "DEP")
        if covered:
            conn.execute(text("UPDATE finding SET status = 'fixed', updated_at = now() WHERE id = :id"), {"id": fid})
            fixed += 1
        else:
            conn.execute(text("UPDATE finding SET last_seen = now(), scan_run_id = :s WHERE id = :id"),
                         {"id": fid, "s": scan_id})
            carried += 1

    for path, sha in result.file_hashes.items():
        conn.execute(text(
            "INSERT INTO file_hash_cache (tenant_id, repository_id, path, sha256, last_scan_id) VALUES (:t, :r, :p, :h, :s)"
            " ON CONFLICT (tenant_id, repository_id, path) DO UPDATE SET sha256 = EXCLUDED.sha256,"
            " last_scan_id = EXCLUDED.last_scan_id, updated_at = now()"),
            {"t": tenant_id, "r": repo_id, "p": path, "h": sha, "s": scan_id})
    conn.execute(text("DELETE FROM file_hash_cache WHERE repository_id = :r AND last_scan_id <> :s"),
                 {"r": repo_id, "s": scan_id})

    seen_uses: list[str] = []
    for comp in result.components:
        component_id = _ensure_component(conn, comp)
        key = _use_key(repo_id, comp)
        seen_uses.append(key)
        evidence = {**(comp.evidence or {}), "repository_id": str(repo_id)}
        conn.execute(text(
            "INSERT INTO component_use (tenant_id, component_id, use_key, version, version_source, module_id,"
            " resource_name, owner_team, direct, evidence, rg_ids) VALUES (:t, :c, :k, :v, :vs, :m, :res, :own, :d,"
            " CAST(:ev AS jsonb), :rgs) ON CONFLICT (tenant_id, use_key) DO UPDATE SET last_seen = now(),"
            " status = 'present', evidence = EXCLUDED.evidence, owner_team = EXCLUDED.owner_team,"
            " rg_ids = EXCLUDED.rg_ids, updated_at = now()"),
            {"t": tenant_id, "c": component_id, "k": key, "v": comp.version, "vs": comp.version_source,
             "m": module_ids.get(comp.module) if comp.module else None, "res": comp.resource, "own": comp.owner_team,
             "d": comp.direct, "ev": _j(evidence), "rgs": rg_ids})
    conn.execute(text(
        "UPDATE component_use SET status = 'removed', updated_at = now() WHERE evidence->>'repository_id' = :r"
        " AND status = 'present' AND NOT (use_key = ANY(:keys))"), {"r": str(repo_id), "keys": seen_uses})
    return {"findings_new": new, "findings_fixed": fixed, "findings_carried": carried,
            "components": len(result.components)}


def _ensure_component(conn: Connection, comp: ComponentUse) -> UUID:
    row = conn.execute(text("SELECT id FROM component WHERE purl = :p"), {"p": comp.purl}).first()
    if row:
        return row[0]
    conn.execute(text("INSERT INTO component (purl, cpe, ecosystem, name) VALUES (:p, :cpe, :e, :n) "
                      "ON CONFLICT (purl) DO NOTHING"),
                 {"p": comp.purl, "cpe": comp.cpe, "e": comp.ecosystem, "n": comp.name})
    return conn.execute(text("SELECT id FROM component WHERE purl = :p"), {"p": comp.purl}).scalar_one()


# ----------------------------------------------------------------------------------------------------------- ingest
def start_ingest_run(conn: Connection, run_key: str) -> UUID | None:
    """Idempotent: returns None when a run with this key already succeeded."""
    row = conn.execute(text("SELECT id, status FROM ingest_run WHERE run_key = :k"), {"k": run_key}).first()
    if row and row[1] in ("succeeded", "not_modified"):
        return None
    if row:
        conn.execute(text("UPDATE ingest_run SET status = 'running', started_at = now(), error_class = NULL "
                          "WHERE id = :id"), {"id": row[0]})
        return row[0]
    return conn.execute(text("INSERT INTO ingest_run (run_key, status) VALUES (:k, 'running') RETURNING id"),
                        {"k": run_key}).scalar_one()


def finish_ingest_run(conn: Connection, run_id: UUID, status: str, stats: dict[str, Any],
                      error_class: str | None = None, etag: str | None = None, last_modified: str | None = None) -> None:
    conn.execute(text(
        "UPDATE ingest_run SET status = :s, source_stats = CAST(:st AS jsonb), error_class = :e, finished_at = now(),"
        " feed_etag = :etag, feed_last_modified = :lm WHERE id = :id"),
        {"s": status, "st": _j(stats), "e": error_class, "etag": etag, "lm": last_modified, "id": run_id})


def feed_validators(conn: Connection) -> tuple[str | None, str | None]:
    row = conn.execute(text("SELECT feed_etag, feed_last_modified FROM ingest_run WHERE status = 'succeeded' "
                            "ORDER BY finished_at DESC LIMIT 1")).first()
    return (row[0], row[1]) if row else (None, None)


def fresh_cve_facts(conn: Connection, max_age_hours: int) -> dict[str, CveFacts]:
    """CVE facts with NVD data refreshed within ``max_age_hours`` (reused to avoid NVD calls; NVD rate limits)."""
    if max_age_hours <= 0:
        return {}
    rows = conn.execute(text(
        "SELECT id, cvss, epss, kev, kev_added, cwes, products, sources, refreshed_at FROM cve"
        " WHERE refreshed_at > now() - make_interval(hours => :h) AND 'nvd' = ANY(sources)"),
        {"h": max_age_hours}).mappings().all()
    return {r["id"]: CveFacts(
        id=r["id"], cvss=float(r["cvss"]) if r["cvss"] is not None else None,
        epss=float(r["epss"]) if r["epss"] is not None else None, cwes=list(r["cwes"]), kev=r["kev"],
        kev_added=str(r["kev_added"]) if r["kev_added"] else None,
        products=[AffectedProduct(**p) for p in r["products"]], sources=list(r["sources"]),
        refreshed_at=r["refreshed_at"]) for r in rows}


def advisory_hashes_by_cve(conn: Connection, cves: list[str]) -> dict[str, set[str]]:
    """CVE id -> url_hashes of already persisted advisories linked to it (for cross-source dedupe)."""
    if not cves:
        return {}
    rows = conn.execute(text(
        "SELECT ac.cve_id, a.url_hash FROM advisory_cve ac JOIN advisory a ON a.id = ac.advisory_id"
        " WHERE ac.cve_id = ANY(:c)"), {"c": cves}).all()
    out: dict[str, set[str]] = {}
    for cve, h in rows:
        out.setdefault(cve, set()).add(h)
    return out


def persist_advisories(conn: Connection, advisories: list[Advisory], reenrich_days: int = 14) -> dict[str, Any]:
    new_hashes: list[str] = []
    updated = 0
    for adv in advisories:
        for cve, facts in adv.cve_facts.items():
            conn.execute(text(
                "INSERT INTO cve (id, cvss, epss, kev, kev_added, cwes, products, sources, refreshed_at) VALUES"
                " (:id, :cvss, :epss, :kev, :kev_added, :cwes, CAST(:products AS jsonb), :sources,"
                " COALESCE(:refreshed, now()))"
                " ON CONFLICT (id) DO UPDATE SET cvss = EXCLUDED.cvss, epss = EXCLUDED.epss, kev = EXCLUDED.kev,"
                " kev_added = EXCLUDED.kev_added, cwes = EXCLUDED.cwes, products = EXCLUDED.products,"
                " sources = EXCLUDED.sources, refreshed_at = EXCLUDED.refreshed_at"),
                {"id": cve, "cvss": facts.cvss, "epss": facts.epss, "kev": facts.kev, "kev_added": facts.kev_added,
                 "cwes": facts.cwes, "products": _j([asdict(p) for p in facts.products]), "sources": facts.sources,
                 "refreshed": facts.refreshed_at})
        params = {
            "source": adv.source, "url": adv.url, "hash": adv.url_hash, "guid": adv.guid, "title": adv.title[:300],
            "summary": adv.summary[:600], "published": adv.published_at,
            "severity": adv.severity.value if adv.severity else None, "est": adv.severity_estimated, "cvss": adv.cvss,
            "owasp": adv.owasp_id, "zd": adv.is_zero_day, "ae": adv.actively_exploited,
            "products": _j([asdict(p) for p in adv.products]), "by": adv.classified_by,
            "conf": adv.classification_confidence.value, "enr": _j({"classification": adv.classification_evidence}),
            "days": reenrich_days,
        }
        row = conn.execute(text(
            "INSERT INTO advisory (source, url, url_hash, guid, title, summary, published_at, severity,"
            " severity_estimated, cvss, owasp_id, is_zero_day, actively_exploited, products, classified_by,"
            " classification_confidence, enrichment, last_enriched_at) VALUES (:source, :url, :hash, :guid, :title,"
            " :summary, :published, :severity, :est, :cvss, :owasp, :zd, :ae, CAST(:products AS jsonb), :by, :conf,"
            " CAST(:enr AS jsonb), now()) ON CONFLICT (url_hash) DO UPDATE SET severity = EXCLUDED.severity,"
            " severity_estimated = EXCLUDED.severity_estimated, cvss = EXCLUDED.cvss, owasp_id = EXCLUDED.owasp_id,"
            " is_zero_day = EXCLUDED.is_zero_day, actively_exploited = EXCLUDED.actively_exploited,"
            " products = EXCLUDED.products, enrichment = EXCLUDED.enrichment, last_enriched_at = now(),"
            " classified_by = EXCLUDED.classified_by, classification_confidence = EXCLUDED.classification_confidence,"
            " updated_at = now() WHERE advisory.first_seen_at > now() - make_interval(days => :days)"
            " RETURNING id, (xmax = 0) AS inserted"), params).first()
        if row is None:
            continue
        adv_id, inserted = row
        if inserted:
            new_hashes.append(adv.url_hash)
        else:
            updated += 1
        for cve in adv.cves:
            conn.execute(text("INSERT INTO advisory_cve (advisory_id, cve_id) VALUES (:a, :c) ON CONFLICT DO NOTHING"),
                         {"a": adv_id, "c": cve})
    return {"new": len(new_hashes), "updated": updated, "new_hashes": new_hashes}


def llm_classifications(conn: Connection, url_hashes: list[str]) -> dict[str, dict[str, Any]]:
    """Stored LLM classifications (reused on re-ingest so the model is not called again for the same report)."""
    rows = conn.execute(text(
        "SELECT url_hash, owasp_id, classification_confidence, enrichment -> 'classification' -> 'owasp' AS evidence"
        " FROM advisory WHERE url_hash = ANY(:h) AND classified_by = 'llm' AND owasp_id IS NOT NULL"),
        {"h": url_hashes}).mappings().all()
    return {r["url_hash"]: dict(r) for r in rows}


def load_advisories(conn: Connection, url_hashes: list[str] | None = None, since_days: int = 365
                    ) -> tuple[list[Advisory], dict[str, UUID]]:
    """Advisories for matching: the given ones, else those seen within ``since_days`` plus all with a KEV CVE."""
    if url_hashes is not None:
        rows = conn.execute(text("SELECT * FROM advisory WHERE url_hash = ANY(:h)"), {"h": url_hashes}).mappings().all()
    else:
        rows = conn.execute(text(
            "SELECT a.* FROM advisory a WHERE a.first_seen_at > now() - make_interval(days => :d) OR EXISTS ("
            " SELECT 1 FROM advisory_cve ac JOIN cve c ON c.id = ac.cve_id WHERE ac.advisory_id = a.id AND c.kev)"),
            {"d": since_days}).mappings().all()
    ids = [r["id"] for r in rows]
    cve_rows = conn.execute(text(
        "SELECT ac.advisory_id, c.* FROM advisory_cve ac JOIN cve c ON c.id = ac.cve_id WHERE ac.advisory_id = ANY(:ids)"),
        {"ids": ids}).mappings().all()
    facts_by_adv: dict[UUID, dict[str, CveFacts]] = {}
    for c in cve_rows:
        facts_by_adv.setdefault(c["advisory_id"], {})[c["id"]] = CveFacts(
            id=c["id"], cvss=float(c["cvss"]) if c["cvss"] is not None else None, cwes=list(c["cwes"]),
            kev=c["kev"], kev_added=str(c["kev_added"]) if c["kev_added"] else None,
            products=[AffectedProduct(**p) for p in c["products"]], sources=list(c["sources"]))
    out: list[Advisory] = []
    id_by_hash: dict[str, UUID] = {}
    for r in rows:
        facts = facts_by_adv.get(r["id"], {})
        adv = Advisory(
            source=r["source"], url=r["url"], url_hash=r["url_hash"], title=r["title"], summary=r["summary"],
            published_at=r["published_at"], guid=r["guid"], cves=sorted(facts), cve_facts=facts,
            products=[AffectedProduct(**p) for p in r["products"]], owasp_id=r["owasp_id"],
            is_zero_day=r["is_zero_day"], actively_exploited=r["actively_exploited"],
            severity=Severity(r["severity"]) if r["severity"] else None,
            severity_estimated=r["severity_estimated"], cvss=float(r["cvss"]) if r["cvss"] is not None else None)
        out.append(adv)
        id_by_hash[adv.url_hash] = r["id"]
    return out, id_by_hash


# ---------------------------------------------------------------------------------------------------------- matches
def load_component_uses(conn: Connection) -> list[ComponentUse]:
    rows = conn.execute(text(
        "SELECT cu.id, cu.version, cu.version_source, cu.resource_name, cu.owner_team, cu.direct, cu.evidence,"
        " c.purl, c.cpe, c.ecosystem, c.name, m.name AS module FROM component_use cu"
        " JOIN component c ON c.id = cu.component_id LEFT JOIN module m ON m.id = cu.module_id"
        " WHERE cu.status = 'present'")).mappings().all()
    return [ComponentUse(
        ecosystem=r["ecosystem"], name=r["name"], version=r["version"], purl=r["purl"],
        version_source=r["version_source"], module=r["module"], resource=r["resource_name"], cpe=r["cpe"],
        direct=r["direct"], evidence=dict(r["evidence"]), owner_team=r["owner_team"], db_id=r["id"]) for r in rows]


def persist_matches(conn: Connection, tenant_id: UUID, matches: list[Match], adv_id_by_hash: dict[str, UUID],
                    advisories_in_scope: list[str] | None, uses_in_scope: list[UUID] | None) -> dict[str, int]:
    """Upsert matches (match.rg_ids inherit from the component use) and resolve stale ones within scope."""
    seen: set[tuple[UUID, UUID]] = set()
    new = 0
    for m in matches:
        if m.component_use_id is None:
            continue
        adv_id = adv_id_by_hash[m.advisory_url_hash]
        seen.add((adv_id, m.component_use_id))
        inserted = conn.execute(text(
            "INSERT INTO match (tenant_id, advisory_id, component_use_id, confidence, verdict, step, reason, evidence,"
            " is_zero_day, rg_ids) SELECT :t, :a, cu.id, :c, :v, :s, :r, CAST(:ev AS jsonb), :zd, cu.rg_ids"
            " FROM component_use cu WHERE cu.id = :u"
            " ON CONFLICT (tenant_id, advisory_id, component_use_id) DO UPDATE SET confidence = EXCLUDED.confidence,"
            " verdict = EXCLUDED.verdict, step = EXCLUDED.step, reason = EXCLUDED.reason, evidence = EXCLUDED.evidence,"
            " is_zero_day = EXCLUDED.is_zero_day, rg_ids = EXCLUDED.rg_ids, last_seen = now(), updated_at = now(),"
            " status = CASE WHEN match.status = 'resolved' THEN 'open' ELSE match.status END RETURNING (xmax = 0)"),
            {"t": tenant_id, "a": adv_id, "u": m.component_use_id, "c": m.confidence.value, "v": m.verdict,
             "s": m.step, "r": m.reason[:1000], "ev": _j(m.evidence), "zd": m.is_zero_day}).scalar_one()
        new += int(bool(inserted))
    resolved = 0
    stale = conn.execute(text(
        "SELECT id, advisory_id, component_use_id FROM match WHERE status = 'open'"
        " AND (CAST(:advs AS uuid[]) IS NULL OR advisory_id = ANY(:advs))"
        " AND (CAST(:uses AS uuid[]) IS NULL OR component_use_id = ANY(:uses))"),
        {"advs": [adv_id_by_hash[h] for h in advisories_in_scope] if advisories_in_scope is not None else None,
         "uses": uses_in_scope}).all()
    for mid, aid, uid in stale:
        if (aid, uid) not in seen:
            conn.execute(text("UPDATE match SET status = 'resolved', updated_at = now() WHERE id = :id"), {"id": mid})
            resolved += 1
    return {"matches_new": new, "matches_resolved": resolved, "matches_total": len(seen)}


# ---------------------------------------------------------------------------------------------------------- posture
def posture(conn: Connection) -> tuple[Posture, dict[str, Any]]:
    """Posture for the RGs visible in the current RLS context."""
    mods = conn.execute(text("SELECT name, assessed_areas FROM module ORDER BY name")).all()
    assessed = {name: set(areas) for name, areas in mods}
    frows = conn.execute(text(
        "SELECT f.rule_id, f.file, f.line, f.snippet, f.severity, f.confidence, f.status, f.fingerprint, m.name AS module"
        " FROM finding f JOIN module m ON m.id = f.module_id WHERE f.status = 'open'")).mappings().all()
    findings = [Finding(rule_id=r["rule_id"], file=r["file"], line=r["line"], snippet=r["snippet"], module=r["module"],
                        severity=Severity(r["severity"]), confidence=Confidence(r["confidence"]), status=r["status"],
                        fingerprint=r["fingerprint"]) for r in frows]
    mrows = conn.execute(text(
        "SELECT a.url_hash, a.title, a.severity, c.purl, c.name, cu.version, m.name AS module, cu.resource_name,"
        " mt.confidence, mt.verdict, mt.reason, mt.is_zero_day, mt.step, EXISTS (SELECT 1 FROM advisory_cve ac"
        " JOIN cve ON cve.id = ac.cve_id WHERE ac.advisory_id = a.id AND cve.kev) AS kev FROM match mt"
        " JOIN advisory a ON a.id = mt.advisory_id JOIN component_use cu ON cu.id = mt.component_use_id"
        " JOIN component c ON c.id = cu.component_id LEFT JOIN module m ON m.id = cu.module_id"
        " WHERE mt.status = 'open'")).mappings().all()
    matches = [Match(advisory_url_hash=r["url_hash"], advisory_title=r["title"], component_purl=r["purl"],
                     component_name=r["name"], version=r["version"], module=r["module"], resource=r["resource_name"],
                     confidence=Confidence(r["confidence"]), verdict=r["verdict"], reason=r["reason"], cves=[],
                     is_zero_day=r["is_zero_day"], step=r["step"]) for r in mrows]
    severity = {r["url_hash"]: Severity(r["severity"]) if r["severity"] else None for r in mrows}
    kev = {r["url_hash"] for r in mrows if r["kev"]}
    result = compute_posture([n for n, _ in mods], findings, matches, assessed, severity, kev)
    since = datetime.now(UTC) - timedelta(days=1)
    extra = {
        "advisories_today": conn.execute(text("SELECT count(*) FROM advisory WHERE first_seen_at >= :s"),
                                         {"s": since}).scalar_one(),
        "components": conn.execute(text("SELECT count(DISTINCT component_id) FROM component_use "
                                        "WHERE status = 'present'")).scalar_one(),
    }
    return result, extra


def write_audit(conn: Connection, tenant_id: UUID, actor_oid: str, actor_type: str, action: str, target: str | None,
                result: str, rg_ids: list[UUID] | None = None, args: dict[str, Any] | None = None) -> None:
    args_hash = hashlib.sha256(_j(args).encode()).hexdigest() if args else None
    conn.execute(text(
        "INSERT INTO audit_event (tenant_id, actor_oid, actor_type, action, target, scope_rg_ids, args_hash, result)"
        " VALUES (:t, :a, :at, :act, :tg, :rgs, :h, :r)"),
        {"t": tenant_id, "a": actor_oid, "at": actor_type, "act": action, "tg": target, "rgs": rg_ids or [],
         "h": args_hash, "r": result})
