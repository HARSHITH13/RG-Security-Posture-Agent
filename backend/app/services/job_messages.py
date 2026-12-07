"""Background job messages and their execution (shared by the in-process dispatcher and the Functions workers).

Queue messages are validated strictly on receipt (``extra="forbid"``, typed ids, allowlisted kinds) and carry only
identifiers, never code, credentials or tokens.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

from app.core.config import Settings
from app.observability.logging import get_logger

log = get_logger(__name__)

SCAN_QUEUE, INGEST_QUEUE, MATCH_QUEUE = "scan-jobs", "ingest-jobs", "match-jobs"


class _Job(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ScanJob(_Job):
    type: Literal["scan"] = "scan"
    scan_id: UUID
    tenant_id: UUID
    rg_ids: list[UUID] = Field(max_length=500)
    actor_oid: str = Field(max_length=200)
    kind: Literal["local", "github", "azure"]
    ref: str = Field(min_length=1, max_length=500)
    branch: str | None = Field(default=None, max_length=255, pattern=r"^[A-Za-z0-9._/-]+$")


class IngestJob(_Job):
    type: Literal["ingest"] = "ingest"
    run_key: str = Field(max_length=100)
    run_id: UUID | None = None


class MatchJob(_Job):
    type: Literal["match"] = "match"
    tenant_id: UUID | None = None  # None = every tenant (after an ingest)
    advisory_hashes: list[Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]] | None = Field(default=None,
                                                                                         max_length=2000)


Job = Annotated[ScanJob | IngestJob | MatchJob, Field(discriminator="type")]
_JOB = TypeAdapter(Job)
QUEUE_OF = {"scan": SCAN_QUEUE, "ingest": INGEST_QUEUE, "match": MATCH_QUEUE}


def to_message(job: ScanJob | IngestJob | MatchJob) -> str:
    return job.model_dump_json()


def from_message(raw: str | bytes) -> ScanJob | IngestJob | MatchJob:
    if len(raw) > 64_000:
        raise ValueError("job message too large")
    job: ScanJob | IngestJob | MatchJob = _JOB.validate_json(raw)
    return job


class Submitter(Protocol):
    def submit(self, job: ScanJob | IngestJob | MatchJob) -> None: ...


def execute(job: ScanJob | IngestJob | MatchJob, settings: Settings, dispatcher: Submitter) -> dict[str, Any]:
    """Run one job. Matching after a scan / ingest is queued as its own MatchJob (match_worker)."""
    from app.services import jobs

    if isinstance(job, ScanJob):
        if jobs.scan_already_done(job.scan_id, job.tenant_id, job.rg_ids):
            log.info("scan_job_skipped", scan_id=str(job.scan_id), reason="already finished")
            return {"skipped": True}
        outcome = jobs.run_scan_job(job, settings)
        dispatcher.submit(MatchJob(tenant_id=job.tenant_id))
        return {"scan_id": str(outcome.scan_id), "persisted": outcome.persisted}
    if isinstance(job, IngestJob):
        result = jobs.ingest_job(job.run_key, settings, job.run_id, rematch=False)
        if result.status == "succeeded" and result.outcome is not None:
            dispatcher.submit(MatchJob(advisory_hashes=[a.url_hash for a in result.outcome.advisories]))
        return {"status": result.status}
    if job.tenant_id is not None:
        return jobs.match_tenant(job.tenant_id, job.advisory_hashes)
    return jobs.match_all_tenants(job.advisory_hashes)
