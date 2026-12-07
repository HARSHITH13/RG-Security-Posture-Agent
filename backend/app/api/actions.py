"""Write endpoints: scan and ingest triggers (202 + background job) and their status."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import text

from app.api.context import RequestContext, require
from app.api.schemas import IngestAccepted, IngestRun, ScanAccepted, ScanRequest, ScanStatus
from app.core.config import Settings
from app.db import queries, repo
from app.db.session import scoped
from app.services import jobs
from app.services.dispatch import Dispatcher
from app.services.job_messages import IngestJob, ScanJob
from app.services.sources import SourceError, resolve_local_path

router = APIRouter(prefix="/api", tags=["jobs"])

Viewer = Annotated[RequestContext, Depends(require("Viewer"))]
Scanner = Annotated[RequestContext, Depends(require("Scanner"))]
_ADVISORY_LOCK = text("SELECT pg_advisory_xact_lock(hashtext('rgsec-manual-ingest'))")


def _settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def _dispatcher(request: Request) -> Dispatcher:
    dispatcher: Dispatcher = request.app.state.dispatcher
    return dispatcher


def resolve_local_source(root: Path | None, ref: str) -> Path:
    """Resolve ``ref`` inside the allowlisted local root (path traversal and symlink escapes are rejected)."""
    try:
        return resolve_local_path(root, ref)
    except SourceError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc


@router.post("/scan", response_model=ScanAccepted, status_code=202)
def start_scan(body: ScanRequest, ctx: Scanner, settings: Annotated[Settings, Depends(_settings)],
               dispatcher: Annotated[Dispatcher, Depends(_dispatcher)]) -> ScanAccepted:
    if body.kind == "local":
        ref = resolve_local_source(settings.scan_local_root, body.ref).as_posix()
    else:
        from app.adapters.repo_fetch import normalize_ref

        try:
            ref = normalize_ref(body.kind, body.ref)
        except SourceError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
    rg_ids = list(ctx.rg_ids)
    scan_id = jobs.queue_scan(ctx.tenant_id, rg_ids, ctx.oid, body.kind, ref, ctx.actor_type)
    dispatcher.submit(ScanJob(scan_id=scan_id, tenant_id=ctx.tenant_id, rg_ids=rg_ids, actor_oid=ctx.oid,
                              kind=body.kind, ref=ref, branch=body.branch))
    return ScanAccepted(scan_id=str(scan_id))


@router.get("/scans/{scan_id}", response_model=ScanStatus)
def scan_status(scan_id: UUID, ctx: Viewer) -> dict[str, Any]:
    with scoped("app", ctx.tenant_id, list(ctx.rg_ids)) as conn:
        run = queries.scan_run(conn, scan_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return run


@router.post("/ingest", response_model=IngestAccepted, status_code=202)
def start_ingest(ctx: Scanner, settings: Annotated[Settings, Depends(_settings)],
                 dispatcher: Annotated[Dispatcher, Depends(_dispatcher)]) -> IngestAccepted:
    now = datetime.now(UTC)
    run_key = f"manual-{now:%Y%m%dT%H%M%S}"
    with scoped("ingest") as conn:
        # Serialise concurrent triggers so the rate limit cannot be raced.
        conn.execute(_ADVISORY_LOCK)
        last = queries.last_manual_ingest_at(conn)
        if last is not None:
            wait = settings.ingest_manual_min_interval_s - (now - last).total_seconds()
            if wait > 0:
                raise HTTPException(status_code=429, detail="Ingest was triggered recently. Try again later",
                                    headers={"Retry-After": str(int(wait) + 1)})
        run_id = repo.start_ingest_run(conn, run_key)
    if run_id is None:
        raise HTTPException(status_code=409, detail="Ingest already completed")
    with scoped("app", ctx.tenant_id, list(ctx.rg_ids)) as conn:
        repo.write_audit(conn, ctx.tenant_id, ctx.oid, ctx.actor_type, "ingest_requested", run_key, "accepted",
                         list(ctx.rg_ids))
    dispatcher.submit(IngestJob(run_key=run_key, run_id=run_id))
    return IngestAccepted(run_id=str(run_id))


@router.get("/ingest/runs", response_model=list[IngestRun])
def ingest_runs(ctx: Viewer, limit: Annotated[int, Query(ge=1, le=100)] = 20) -> list[dict[str, Any]]:
    with scoped("app", ctx.tenant_id, list(ctx.rg_ids)) as conn:
        return queries.ingest_runs(conn, limit)
