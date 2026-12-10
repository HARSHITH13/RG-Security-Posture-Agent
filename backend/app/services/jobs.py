"""Use-case services shared by the CLI, API and Functions workers."""

from __future__ import annotations

import shutil
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

from sqlalchemy import text

from app.adapters.llm.gateway import LlmGateway
from app.core.config import Settings, get_settings
from app.core.models import Advisory, Confidence, ScanResult
from app.db import repo
from app.db.session import scoped
from app.engines.ingest.classify_llm import classify_with_llm
from app.engines.ingest.pipeline import IngestOutcome, drop_cross_source_duplicates, run_ingest
from app.engines.matching.matcher import match_advisories
from app.engines.scanner.extract import extract_archive
from app.engines.scanner.orchestrator import scan
from app.observability.logging import get_logger
from app.services.job_messages import ScanJob

log = get_logger(__name__)


@dataclass
class ScanOutcome:
    scan_id: UUID
    result: ScanResult
    persisted: dict[str, int]
    matching: dict[str, int] = field(default_factory=dict)


def queue_scan(tenant_id: UUID, rg_ids: list[UUID], actor_oid: str, kind: str, ref: str,
               actor_type: str = "user") -> UUID:
    """Register the code source and a queued scan run. The scan itself runs in a worker."""
    with scoped("app", tenant_id, rg_ids) as conn:
        source_id = repo.upsert_code_source(conn, tenant_id, kind, ref, rg_ids, actor_oid)
        scan_id = repo.start_scan_run(conn, tenant_id, source_id, actor_oid, status="queued")
        repo.write_audit(conn, tenant_id, actor_oid, actor_type, "scan_requested", str(scan_id), "accepted", rg_ids,
                         {"kind": kind, "ref": ref})
    return scan_id


def scan_local(path: Path, tenant_id: UUID, rg_ids: list[UUID], actor_oid: str, *, full: bool = False,
               settings: Settings | None = None) -> ScanOutcome:
    """Scan a local directory or archive, persist results and re-match the tenant's inventory."""
    path = path.resolve()
    if not path.exists():
        raise FileNotFoundError("scan target not found")
    scan_id = queue_scan(tenant_id, rg_ids, actor_oid, "local", path.as_posix())
    return run_local_scan(scan_id, path, tenant_id, rg_ids, actor_oid, full=full, settings=settings)


def run_local_scan(scan_id: UUID, path: Path, tenant_id: UUID, rg_ids: list[UUID], actor_oid: str, *,
                   full: bool = False, settings: Settings | None = None, rematch: bool = True,
                   display_name: str | None = None) -> ScanOutcome:
    """Run a queued scan of a local directory or archive (worker side)."""
    settings = settings or get_settings()
    tmpdir: Path | None = None
    with scoped("app", tenant_id, rg_ids) as conn:
        source_id = repo.mark_scan_running(conn, scan_id)
    try:
        if path.is_file():
            tmpdir = Path(tempfile.mkdtemp(prefix="rgsec-src-"))
            root = extract_archive(path, tmpdir)
        elif path.is_dir():
            root = path
        else:
            raise FileNotFoundError("scan target not found")
        with scoped("app", tenant_id, rg_ids) as conn:
            repo_id = repo.upsert_repository(conn, tenant_id, source_id, display_name or path.stem, rg_ids)
            prev = None if full else repo.previous_hashes(conn, repo_id)
            suppressed = repo.active_suppressions(conn)
        result = scan(root, settings=settings, previous_hashes=prev, suppressed_fingerprints=suppressed)
        with scoped("app", tenant_id, rg_ids) as conn:
            persisted = repo.persist_scan(conn, tenant_id, repo_id, scan_id, result, rg_ids)
            repo.finish_scan_run(conn, scan_id, "succeeded", {**result.stats, **persisted})
            repo.write_audit(conn, tenant_id, actor_oid, "user", "scan", str(source_id), "succeeded", rg_ids,
                             {"source": path.name, "full": full})
    except Exception as exc:
        with scoped("app", tenant_id, rg_ids) as conn:
            repo.finish_scan_run(conn, scan_id, "failed", {}, type(exc).__name__)
            repo.write_audit(conn, tenant_id, actor_oid, "user", "scan", str(source_id), "failed", rg_ids)
        raise
    finally:
        if tmpdir is not None:
            shutil.rmtree(tmpdir, ignore_errors=True)
    matching = match_tenant(tenant_id) if rematch else {}
    return ScanOutcome(scan_id, result, persisted, matching)


def scan_already_done(scan_id: UUID, tenant_id: UUID, rg_ids: list[UUID]) -> bool:
    """Queue messages can be delivered more than once; a finished scan is not repeated."""
    with scoped("app", tenant_id, rg_ids) as conn:
        status = conn.execute(text("SELECT status FROM scan_run WHERE id = :id"), {"id": scan_id}).scalar_one_or_none()
    return status == "succeeded"


def run_scan_job(job: ScanJob, settings: Settings) -> ScanOutcome:
    """Worker entry for a queued scan. Local paths are re-validated against the allowlisted root here too."""
    from app.services.sources import resolve_local_path

    if job.kind == "local":
        path = resolve_local_path(settings.scan_local_root, job.ref)
        return run_local_scan(job.scan_id, path, job.tenant_id, job.rg_ids, job.actor_oid, settings=settings,
                              rematch=False)
    from app.adapters.repo_fetch import fetch_archive

    with tempfile.TemporaryDirectory(prefix="rgsec-fetch-") as tmp:
        try:
            archive = fetch_archive(job.kind, job.ref, job.branch, Path(tmp), settings)
        except Exception as exc:
            with scoped("app", job.tenant_id, job.rg_ids) as conn:
                repo.finish_scan_run(conn, job.scan_id, "failed", {}, type(exc).__name__)
            raise
        return run_local_scan(job.scan_id, archive, job.tenant_id, job.rg_ids, job.actor_oid, settings=settings,
                              rematch=False, display_name=job.ref.rstrip("/").rsplit("/", 1)[-1])


@dataclass
class IngestJobOutcome:
    run_key: str
    status: str
    outcome: IngestOutcome | None
    stats: dict[str, Any]


def ingest_job(run_key: str | None = None, settings: Settings | None = None,
               run_id: UUID | None = None, rematch: bool = True) -> IngestJobOutcome:
    """Idempotent ingest run keyed by ``run_key`` (default: today's UTC date).

    ``run_id`` is passed when the API already registered the run (so it could return the id with 202).
    """
    settings = settings or get_settings()
    run_key = run_key or datetime.now(UTC).strftime("%Y-%m-%d")
    with scoped("ingest") as conn:
        if run_id is None:
            run_id = repo.start_ingest_run(conn, run_key)
        etag, last_modified = repo.feed_validators(conn)
        live = not settings.ingest_fixture_mode
        cve_cache = repo.fresh_cve_facts(conn, settings.cve_cache_hours) if live and run_id is not None else {}
    if run_id is None:
        return IngestJobOutcome(run_key, "skipped", None, {"reason": "run already succeeded"})
    try:
        outcome = run_ingest(settings, etag=etag if live else None, last_modified=last_modified if live else None,
                             cve_cache=cve_cache)
    except Exception as exc:
        with scoped("ingest") as conn:
            repo.finish_ingest_run(conn, run_id, "failed", {}, type(exc).__name__)
        log.error("ingest_failed", run_key=run_key, error=type(exc).__name__)
        raise
    if outcome.not_modified:
        with scoped("ingest") as conn:
            repo.finish_ingest_run(conn, run_id, "not_modified", {"items": 0}, etag=outcome.etag,
                                   last_modified=outcome.last_modified)
        return IngestJobOutcome(run_key, "not_modified", outcome, {})
    with scoped("ingest") as conn:
        owners = repo.advisory_hashes_by_cve(conn, sorted({c for a in outcome.advisories for c in a.cves}))
    outcome.advisories, dropped = drop_cross_source_duplicates(outcome.advisories, owners)
    outcome.duplicates_cross_source += dropped
    llm_classified = _classify_unresolved(outcome.advisories, settings)
    with scoped("ingest") as conn:
        persisted = repo.persist_advisories(conn, outcome.advisories)
        stats: dict[str, Any] = {
            "items_total": outcome.items_total, "duplicates_in_feed": outcome.duplicates_in_feed,
            "duplicates_cross_source": outcome.duplicates_cross_source,
            "advisories_new": persisted["new"], "advisories_updated": persisted["updated"],
            "errors": len(outcome.errors), "fixture_mode": settings.ingest_fixture_mode,
            "llm_classified": llm_classified, "sources": outcome.source_stats, "enrichment": outcome.enrichment,
        }
        repo.finish_ingest_run(conn, run_id, "succeeded", stats, etag=outcome.etag, last_modified=outcome.last_modified)
    if rematch:
        stats["matching"] = match_all_tenants([a.url_hash for a in outcome.advisories])
    return IngestJobOutcome(run_key, "succeeded", outcome, stats)


def _classify_unresolved(advisories: list[Advisory], settings: Settings) -> int:
    """Reuse stored LLM classifications, then ask the LLM only for advisories the rules left unclassified."""
    with scoped("ingest") as conn:
        stored = repo.llm_classifications(conn, [a.url_hash for a in advisories if a.owasp_id is None])
    for adv in advisories:
        prev = stored.get(adv.url_hash)
        if adv.owasp_id is None and prev is not None:
            adv.owasp_id = prev["owasp_id"]
            adv.classified_by = "llm"
            adv.classification_confidence = Confidence(prev["classification_confidence"])
            adv.classification_evidence["owasp"] = prev["evidence"] or {"by": "llm"}
    try:
        return classify_with_llm(advisories, LlmGateway(settings))
    except Exception as exc:  # the LLM is optional; ingest must never fail because of it
        log.warning("llm_classification_skipped", error=type(exc).__name__)
        return 0


def _tenant_ids() -> list[UUID]:
    with scoped("ingest") as conn:
        return [r[0] for r in conn.execute(text("SELECT list_tenant_ids()")).all()]


def match_all_tenants(advisory_hashes: list[str] | None = None) -> dict[str, int]:
    totals: dict[str, int] = {}
    for tenant_id in _tenant_ids():
        for k, v in match_tenant(tenant_id, advisory_hashes).items():
            totals[k] = totals.get(k, 0) + v
    return totals


def match_tenant(tenant_id: UUID, advisory_hashes: list[str] | None = None) -> dict[str, int]:
    """Re-match a tenant's inventory. Runs as the ingest worker role with the whole tenant in scope."""
    with scoped("ingest", tenant_id, all_rgs=True) as conn:
        advisories, id_by_hash = repo.load_advisories(conn, advisory_hashes)
        uses = repo.load_component_uses(conn)
        matches = match_advisories(advisories, uses)
        scope = list(id_by_hash) if advisory_hashes is not None else None
        stats = repo.persist_matches(conn, tenant_id, matches, id_by_hash, scope, None)
        repo.write_audit(conn, tenant_id, "rgsec-matcher", "service", "match", None, "succeeded", None,
                         {"advisories": len(advisories), "uses": len(uses)})
    # Every scan and ingest ends in a match job, so the graph is rebuilt here from the committed rows.
    from app.services.graph_updater import refresh_tenant

    graph = refresh_tenant(tenant_id)
    stats["graph_nodes"], stats["graph_edges"] = graph["nodes"], graph["edges"]
    return stats
